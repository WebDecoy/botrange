package proxyfixture

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFixtureRejectsHostnamesAndPublicDestinations(t *testing.T) {
	server := httptest.NewServer(Handler{})
	defer server.Close()
	for _, destination := range []string{"example.invalid:443", "192.0.2.1:443"} {
		connection, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(connection, "CONNECT "+destination+" HTTP/1.1\r\nHost: "+destination+"\r\n\r\n")
		response, readErr := http.ReadResponse(bufio.NewReader(connection), &http.Request{Method: http.MethodConnect})
		_ = connection.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("destination=%s status=%d", destination, response.StatusCode)
		}
	}
}

func TestFixtureTunnelsPinnedPrivateDestination(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	done := make(chan error, 1)
	go func() {
		connection, acceptErr := target.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		defer connection.Close()
		payload := make([]byte, 4)
		if _, readErr := io.ReadFull(connection, payload); readErr != nil {
			done <- readErr
			return
		}
		_, writeErr := connection.Write(payload)
		done <- writeErr
	}()
	server := httptest.NewServer(Handler{})
	defer server.Close()
	connection, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	destination := target.Addr().String()
	_, _ = io.WriteString(connection, "CONNECT "+destination+" HTTP/1.1\r\nHost: "+destination+"\r\n\r\n")
	reader := bufio.NewReader(connection)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", response.StatusCode)
	}
	_, _ = connection.Write([]byte("ping"))
	echo := make([]byte, 4)
	if _, err := io.ReadFull(reader, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo=%q", echo)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
