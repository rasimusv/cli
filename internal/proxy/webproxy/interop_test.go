//go:build interop

package webproxy

// Interop tests run the client against the real reference relay instead of
// the fake one in relay_test.go. They need a checkout of
// github.com/telegramdesktop/tproxy-server at the pinned revision and a Go
// toolchain able to build it:
//
//	WEBPROXY_TPROXY_SERVER=/path/to/tproxy-server \
//		go test -tags interop ./internal/proxy/webproxy/ -run TestInterop -v
//
// The harness mirrors a production layout: the relay serves plain HTTP on
// loopback, a TLS terminator with HTTP/2 in front of it preserves the Host
// and sets one X-Forwarded-For address, and the profile backend is a TCP
// echo listener standing in for the MTProxy. Nothing here touches the
// network beyond 127.0.0.1.

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	// interopHost is the public hostname the reference relay is configured
	// with and the client links point at.
	interopHost = "interop.test"
	// pinnedReferenceRevision is the tproxy-server revision the client's wire
	// behavior is validated against. Set WEBPROXY_TPROXY_SERVER_ALLOW_ANY_REV=1
	// to run against another checkout.
	pinnedReferenceRevision = "c8adb8b7c6b7fc46c12ae3acb68be9070c26a8e8"
)

func TestInterop(t *testing.T) {
	src := os.Getenv("WEBPROXY_TPROXY_SERVER")
	if src == "" {
		t.Skip("set WEBPROXY_TPROXY_SERVER to a tproxy-server checkout to run interop tests")
	}
	rev := gitRevision(t, src)
	if rev != pinnedReferenceRevision && os.Getenv("WEBPROXY_TPROXY_SERVER_ALLOW_ANY_REV") != "1" {
		t.Fatalf("tproxy-server checkout is at %s, want the pinned %s", rev, pinnedReferenceRevision)
	}
	t.Logf("reference relay: tproxy-server@%s", rev)
	bin := buildReferenceRelay(t, src)

	for _, deployment := range []struct{ name, basePath string }{
		{"root", ""},
		{"base-path", "telegram/web"},
	} {
		t.Run(deployment.name, func(t *testing.T) {
			relay := startReferenceRelay(t, bin, deployment.basePath)
			defer relay.stop()
			for _, mode := range allCarriers {
				t.Run(mode, func(t *testing.T) {
					exerciseInteropEcho(t, relay.client, relay.link(mode), mode)
				})
			}
		})
	}
}

// exerciseInteropEcho drives one stream well past the initial credit window,
// several concurrent streams, and a clean transport close.
func exerciseInteropEcho(t *testing.T, client *http.Client, link, mode string) {
	t.Helper()
	tr, err := NewTransport(link, Options{Client: client})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	// One long transfer: more than the initial 4 MiB window in each
	// direction, read in odd-sized chunks so frames are drained through
	// several Reads and WINDOW credit has to come back exactly.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	conn, err := tr.DialContext(ctx, "tcp", interopHost+":443")
	if err != nil {
		t.Fatalf("dial through %s: %v (stage %q)", mode, err, stageOf(err))
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))

	const total = initialStreamWindow + 3*dataChunk
	chunk := make([]byte, dataChunk)
	for i := range chunk {
		chunk[i] = byte(i)
	}
	echoed := make(chan error, 1)
	go func() {
		got, buf := 0, make([]byte, 33333)
		for got < total {
			n, err := conn.Read(buf)
			if err != nil {
				echoed <- fmt.Errorf("read at %d/%d: %w", got, total, err)
				return
			}
			got += n
		}
		echoed <- nil
	}()
	sent := 0
	for sent < total {
		n, err := conn.Write(chunk)
		if err != nil {
			t.Fatalf("write at %d/%d: %v", sent, total, err)
		}
		sent += n
	}
	select {
	case err := <-echoed:
		if err != nil {
			t.Fatalf("%s: echo did not complete: %v", mode, err)
		}
	case <-time.After(60 * time.Second):
		t.Fatalf("%s: echo stalled after %d bytes were written", mode, sent)
	}

	// Concurrent streams share the parent session.
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := tr.DialContext(ctx, "tcp", interopHost+":443")
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			payload := []byte(fmt.Sprintf("interop stream %d", i))
			if _, err := c.Write(payload); err != nil {
				errs <- err
				return
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(c, got); err != nil {
				errs <- err
				return
			}
			if string(got) != string(payload) {
				errs <- fmt.Errorf("stream %d: echo = %q", i, got)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("%s: concurrent stream: %v", mode, err)
	}

	// Close deletes the session on the relay.
	if err := closeWithin(t, tr, 10*time.Second); err != nil {
		t.Fatalf("%s: %v", mode, err)
	}
}

// referenceRelay is a running tproxy-server behind a TLS terminator.
type referenceRelay struct {
	client   *http.Client
	basePath string
	stop     func()
}

func (r *referenceRelay) link(mode string) string {
	if r.basePath == "" {
		return "tg://webproxy?server=" + interopHost + "&secret=" + referenceSecret(mode)
	}
	// A base-path link carries host/path in server and a 0x70-marked secret.
	raw, _ := hex.DecodeString(referenceSecret(mode))
	marked := base64.RawURLEncoding.EncodeToString(append([]byte{markedSecretPrefix}, raw...))
	return "tg://webproxy?server=" + interopHost + "%2F" + r.basePath + "&secret=" + marked
}

// referenceSecret derives the profile secret of a carrier mode. Each mode is
// a separate relay profile, selected by the capability derived from it.
func referenceSecret(mode string) string {
	for i, m := range allCarriers {
		if m == mode {
			return fmt.Sprintf("%02x000102030405060708090a0b0c0d0e", i+1) // 16 bytes
		}
	}
	panic("unknown carrier mode " + mode)
}

func gitRevision(t *testing.T, dir string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").CombinedOutput() // #nosec G204 // test harness input from the environment
	if err != nil {
		t.Fatalf("git rev-parse in %s: %v: %s", dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func buildReferenceRelay(t *testing.T, src string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "tproxy-server")
	cmd := exec.Command("go", "build", "-trimpath", "-o", bin, "./cmd/tproxy-server") // #nosec G204 // test harness input from the environment
	cmd.Dir = src
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build tproxy-server: %v: %s", err, out)
	}
	return bin
}

func startReferenceRelay(t *testing.T, bin, basePath string) *referenceRelay {
	t.Helper()
	dir := t.TempDir()

	backend := startEchoBackend(t)
	site := filepath.Join(dir, "site")
	if err := os.MkdirAll(site, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(site, "index.html"), []byte("<!doctype html><title>site</title>"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	tokenKey := filepath.Join(dir, "token.key")
	if err := os.WriteFile(tokenKey, key, 0o400); err != nil {
		t.Fatal(err)
	}

	var profiles []map[string]string
	for _, mode := range allCarriers {
		profiles = append(profiles, map[string]string{
			"name": mode, "secret": referenceSecret(mode), "backend": backend, "carrier_mode": mode,
		})
	}
	profilesPath := filepath.Join(dir, "profiles.json")
	writeJSON(t, profilesPath, map[string]any{"profiles": profiles}, 0o400)

	listen := "127.0.0.1:" + freePort(t)
	admin := "127.0.0.1:" + freePort(t)
	configPath := filepath.Join(dir, "config.json")
	writeJSON(t, configPath, map[string]any{
		"public_hostname": interopHost,
		"base_path":       basePath,
		"listen":          listen,
		"admin_listen":    admin,
		"public_dir":      site,
		"token_key_file":  tokenKey,
		"profiles_file":   profilesPath,
	}, 0o600)

	// Validate first: the server's own diagnostics beat a silent exit.
	if out, err := exec.Command(bin, "-config", configPath, "-check").CombinedOutput(); err != nil { // #nosec G204 // test harness input from the environment
		t.Fatalf("reference relay rejected the harness configuration: %v: %s", err, out)
	}
	srv := exec.Command(bin, "-config", configPath) // #nosec G204 // test harness input from the environment
	srv.Stderr = os.Stderr
	if err := srv.Start(); err != nil {
		t.Fatalf("start reference relay: %v", err)
	}
	done := make(chan struct{})
	go func() { _ = srv.Wait(); close(done) }()

	// A TLS terminator with HTTP/2, like the documented nginx/Caddy front.
	ca := newTestCA(t)
	target, _ := url.Parse("http://" + listen)
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.FlushInterval = -1
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = interopHost
		proxy.ServeHTTP(w, r)
	}))
	front.EnableHTTP2 = true
	front.TLS = &tls.Config{Certificates: []tls.Certificate{ca.serverCert(t, []string{interopHost})}}
	front.StartTLS()

	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			front.Close()
			_ = srv.Process.Signal(os.Interrupt)
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = srv.Process.Kill()
				<-done
			}
		})
	}
	t.Cleanup(stop) // the safety net for fatal paths

	// Wait until the public listener accepts.
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", listen, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		select {
		case <-done:
			t.Fatal("reference relay exited early")
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("reference relay did not start listening")
		}
		time.Sleep(50 * time.Millisecond)
	}

	return &referenceRelay{
		client:   interopClient(t, ca, front.Listener.Addr().String()),
		basePath: basePath,
		stop:     stop,
	}
}

// interopClient routes the public hostname to the TLS front and verifies the
// test CA; HTTP/2 is negotiated exactly as against a production terminator.
func interopClient(t *testing.T, ca *testCA, front string) *http.Client {
	t.Helper()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	// The transport negotiates TLS itself so that ALPN is chosen per
	// purpose: HTTP/2 for the carrier requests, HTTP/1.1 for upgrades.
	tr.ForceAttemptHTTP2 = true
	tr.TLSClientConfig = &tls.Config{ServerName: interopHost, RootCAs: ca.pool}
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{}
		return d.DialContext(ctx, network, front)
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

// startEchoBackend runs the stand-in for the profile's MTProxy: every
// connection echoes what it receives.
func startEchoBackend(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
	return l.Addr().String()
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

func writeJSON(t *testing.T, path string, v any, mode os.FileMode) {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	// WriteFile applies umask; make the restrictive modes exact.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}
