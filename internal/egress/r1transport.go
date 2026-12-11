package egress

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

const (
	r1TransportProfile        = "chrome-150-non-psk"
	r1TransportImplementation = "github.com/bogdanfinn/tls-client"
	r1TransportVersion        = "1.18.1"
)

func R1TransportProvenance() (subject, profile, implementation, version string) {
	return "egress-r1-transport-driver", r1TransportProfile, r1TransportImplementation, r1TransportVersion
}

type r1TransportClient struct {
	client    tlsclient.HttpClient
	closeOnce sync.Once
}

func newR1TransportClient(dial func(context.Context, string, string) (net.Conn, error), roots *x509.CertPool) (*r1TransportClient, error) {
	if dial == nil {
		return nil, errors.New("R1 transport requires a scoped dialer")
	}
	transportOptions := &tlsclient.TransportOptions{
		RootCAs:                roots,
		DisableCompression:     true,
		MaxIdleConns:           16,
		MaxIdleConnsPerHost:    4,
		MaxConnsPerHost:        4,
		MaxResponseHeaderBytes: 64 << 10,
	}
	client, err := tlsclient.NewHttpClient(tlsclient.NewNoopLogger(),
		tlsclient.WithClientProfile(profiles.Chrome_150),
		tlsclient.WithDialContext(dial),
		tlsclient.WithDisableHttp3(),
		tlsclient.WithDisableSessionTickets(),
		tlsclient.WithNotFollowRedirects(),
		tlsclient.WithTransportOptions(transportOptions),
	)
	if err != nil {
		return nil, err
	}
	return &r1TransportClient{client: client}, nil
}

func (c *r1TransportClient) Close() {
	if c != nil && c.client != nil {
		c.closeOnce.Do(func() { c.client.Close() })
	}
}

func (c *r1TransportClient) Do(request *http.Request) (*http.Response, error) {
	if c == nil || c.client == nil || request == nil || request.URL == nil {
		return nil, errors.New("R1 transport request is incomplete")
	}
	converted, err := fhttp.NewRequestWithContext(request.Context(), request.Method, request.URL.String(), request.Body)
	if err != nil {
		return nil, err
	}
	converted.Host = request.Host
	converted.ContentLength = request.ContentLength
	converted.Close = request.Close
	converted.Header = make(fhttp.Header, len(request.Header)+2)
	for key, values := range request.Header {
		converted.Header[key] = append([]string(nil), values...)
	}
	converted.Header[fhttp.HeaderOrderKey] = r1HeaderOrder(converted.Header)
	converted.Header[fhttp.PHeaderOrderKey] = []string{":method", ":authority", ":scheme", ":path"}
	response, err := c.client.Do(converted)
	if err != nil {
		return nil, err
	}
	headers := make(http.Header, len(response.Header))
	for key, values := range response.Header {
		if key == fhttp.HeaderOrderKey || key == fhttp.PHeaderOrderKey {
			continue
		}
		headers[key] = append([]string(nil), values...)
	}
	trailers := make(http.Header, len(response.Trailer))
	for key, values := range response.Trailer {
		trailers[key] = append([]string(nil), values...)
	}
	return &http.Response{
		Status:           response.Status,
		StatusCode:       response.StatusCode,
		Proto:            response.Proto,
		ProtoMajor:       response.ProtoMajor,
		ProtoMinor:       response.ProtoMinor,
		Header:           headers,
		Body:             response.Body,
		ContentLength:    response.ContentLength,
		TransferEncoding: append([]string(nil), response.TransferEncoding...),
		Close:            response.Close,
		Uncompressed:     response.Uncompressed,
		Trailer:          trailers,
		Request:          request,
	}, nil
}

func r1HeaderOrder(header fhttp.Header) []string {
	preferred := []string{
		"host", "connection", "cache-control", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
		"upgrade-insecure-requests", "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode",
		"sec-fetch-user", "sec-fetch-dest", "referer", "accept-encoding", "accept-language",
		"content-type", "content-length", "origin", "cookie",
	}
	seen := make(map[string]bool, len(header))
	order := make([]string, 0, len(header))
	for _, candidate := range preferred {
		for key := range header {
			if strings.EqualFold(key, candidate) && key != fhttp.HeaderOrderKey && key != fhttp.PHeaderOrderKey {
				lower := strings.ToLower(key)
				if !seen[lower] {
					seen[lower] = true
					order = append(order, lower)
				}
			}
		}
	}
	remaining := make([]string, 0, len(header))
	for key := range header {
		lower := strings.ToLower(key)
		if key != fhttp.HeaderOrderKey && key != fhttp.PHeaderOrderKey && !seen[lower] {
			remaining = append(remaining, lower)
		}
	}
	sort.Strings(remaining)
	for _, lower := range remaining {
		if !seen[lower] {
			seen[lower] = true
			order = append(order, lower)
		}
	}
	return order
}
