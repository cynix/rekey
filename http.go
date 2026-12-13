package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

var requestClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

type httpStatusError int

func (e httpStatusError) Error() string {
	return fmt.Sprintf("HTTP %d %s", e, http.StatusText(int(e)))
}

type googleAuth struct {
	token        string
	quotaProject string
}

func (a googleAuth) header() http.Header {
	header := http.Header{}

	if a.token != "" {
		header.Set("Authorization", "Bearer "+a.token)
	}
	if a.quotaProject != "" {
		header.Set("X-Goog-User-Project", a.quotaProject)
	}

	return header
}

func jsonRequest(ctx context.Context, method, endpoint string, header http.Header, data, result any) error {
	var body []byte

	if data != nil {
		var err error
		body, err = json.Marshal(data)
		if err != nil {
			return err
		}
	}

	return request(ctx, method, endpoint, header, "application/json", body, result)
}

func request(ctx context.Context, method, endpoint string, header http.Header, contentType string, body []byte, result any) error {
	return retryRequest(ctx, retryable, func() error {
		return requestOnce(ctx, method, endpoint, header, contentType, body, result)
	})
}

func retryRequest(ctx context.Context, shouldRetry func(error) bool, send func() error) error {
	for attempt := 0; ; attempt++ {
		err := send()
		if attempt == 2 || !shouldRetry(err) {
			return err
		}

		timer := time.NewTimer(time.Duration(attempt+1) * 200 * time.Millisecond)

		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
}

func retryable(err error) bool {
	var status httpStatusError
	if errors.As(err, &status) {
		return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500
	}

	var transport *url.Error
	return errors.As(err, &transport) || errors.Is(err, io.ErrUnexpectedEOF)
}

func requestOnce(ctx context.Context, method, endpoint string, header http.Header, contentType string, body []byte, result any) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("invalid %s request", method)
	}

	for name, values := range header {
		req.Header[name] = values
	}
	if len(body) != 0 {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := requestClient.Do(req)
	if err != nil {
		var transport *url.Error
		if errors.As(err, &transport) {
			return &url.Error{Op: transport.Op, URL: req.URL.Host, Err: transport.Err}
		}

		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return httpStatusError(resp.StatusCode)
	}
	if result == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil
	}

	if data, ok := result.(*[]byte); ok {
		*data, err = io.ReadAll(io.LimitReader(resp.Body, (16<<20)+1))
		if len(*data) > 16<<20 {
			return errors.New("response exceeds 16 MiB")
		}

		return err
	}

	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(result)
}
