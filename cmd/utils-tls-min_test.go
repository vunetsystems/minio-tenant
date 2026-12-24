package cmd

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	consoleapi "github.com/minio/console/api"
	"github.com/minio/pkg/v3/certs"
)

// handshake connects with a client that offers at most maxVersion to a server set up by newTLSConfig.
func handshake(t *testing.T, maxVersion uint16) error {
	t.Helper()
	certificates := httptest.NewTLSServer(http.NotFoundHandler())
	certificate := certificates.TLS.Certificates[0]
	certificates.Close()

	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = newTLSConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &certificate, nil
	})
	server.StartTLS()
	defer server.Close()

	client := certificates.Client()
	transport := client.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.MaxVersion = maxVersion
	transport.TLSClientConfig.ServerName = "example.com"
	response, err := (&http.Client{Transport: transport}).Get(server.URL)
	if err == nil {
		response.Body.Close()
	}
	return err
}

func TestTLSMinVersion(t *testing.T) {
	if err := handshake(t, tls.VersionTLS12); err != nil {
		t.Fatalf("TLS 1.2 refused without the setting: %v", err)
	}

	t.Setenv(envVuTLSMin, "1.3")
	if err := handshake(t, tls.VersionTLS12); err == nil {
		t.Fatal("TLS 1.2 accepted with " + envVuTLSMin + "=1.3")
	}
	if err := handshake(t, tls.VersionTLS13); err != nil {
		t.Fatalf("TLS 1.3 refused: %v", err)
	}

	if _, err := tlsMinVersion("1.1"); err == nil {
		t.Fatal("a wrong value was accepted")
	}
}

// The console listens on a port of its own and must follow the same setting.
func TestConsoleTLSMinVersion(t *testing.T) {
	certificates := httptest.NewTLSServer(http.NotFoundHandler())
	certificate := certificates.TLS.Certificates[0]
	client := certificates.Client()
	certificates.Close()
	key, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(t.TempDir(), "public.crt"), filepath.Join(t.TempDir(), "private.key")
	for file, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: certificate.Certificate[0]},
		keyFile:  {Type: "PRIVATE KEY", Bytes: key},
	} {
		if err := os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	manager, err := certs.NewManager(t.Context(), certFile, keyFile, tls.LoadX509KeyPair)
	if err != nil {
		t.Fatal(err)
	}
	beforeTLS, beforeCerts, beforeConsole := globalIsTLS, globalTLSCerts, consoleapi.GlobalTLSCertsManager
	t.Cleanup(func() {
		globalIsTLS, globalTLSCerts, consoleapi.GlobalTLSCertsManager = beforeTLS, beforeCerts, beforeConsole
	})
	globalIsTLS, globalTLSCerts, consoleapi.GlobalTLSCertsManager = true, manager, manager

	// connect starts a console and calls it with a client that offers at most maxVersion.
	connect := func(maxVersion uint16) error {
		free, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		console := consoleapi.NewServer(nil)
		console.SetHandler(http.NotFoundHandler())
		console.EnabledListeners = []string{"https"}
		console.Host, console.TLSPort = "127.0.0.1", free.Addr().(*net.TCPAddr).Port
		address := free.Addr().String()
		free.Close()
		go serveConsole(console)
		for i := 0; i < 100; i++ {
			if c, err := net.Dial("tcp", address); err == nil {
				c.Close()
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		transport := client.Transport.(*http.Transport).Clone()
		transport.TLSClientConfig.MaxVersion = maxVersion
		transport.TLSClientConfig.ServerName = "example.com"
		response, err := (&http.Client{Transport: transport}).Get("https://" + address)
		if err != nil {
			return err
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("status %d: not the handler of the console", response.StatusCode)
		}
		return nil
	}

	if err := connect(tls.VersionTLS12); err != nil {
		t.Fatalf("TLS 1.2 refused without the setting: %v", err)
	}
	t.Setenv(envVuTLSMin, "1.3")
	if err := connect(tls.VersionTLS13); err != nil {
		t.Fatalf("TLS 1.3 refused: %v", err)
	}
	if err := connect(tls.VersionTLS12); err == nil {
		t.Fatal("the console accepts TLS 1.2 with " + envVuTLSMin + "=1.3")
	}
	t.Setenv(envVuTLSMin, "1.1")
	if err := serveConsole(consoleapi.NewServer(nil)); err == nil {
		t.Fatal("a wrong value was accepted")
	}
}
