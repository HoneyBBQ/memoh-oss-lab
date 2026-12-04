package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	mailpitPollInterval = 150 * time.Millisecond
	mailpitHTTPTimeout  = 10 * time.Second
	mailpitMaxBodyBytes = 4 * 1024 * 1024
	mailpitListLimit    = 200
)

type mailpitClient struct {
	baseURL string
	http    *http.Client
}

type mailpitMessagesResponse struct {
	Total         int                     `json:"total"`
	MessagesCount int                     `json:"messages_count"`
	Messages      []mailpitMessageSummary `json:"messages"`
}

type mailpitMessageSummary struct {
	ID        string           `json:"ID"`
	MessageID string           `json:"MessageID"`
	Subject   string           `json:"Subject"`
	From      mailpitAddress   `json:"From"`
	To        []mailpitAddress `json:"To"`
	Snippet   string           `json:"Snippet"`
	Size      int              `json:"Size"`
	Tags      []string         `json:"Tags"`
}

type mailpitAddress struct {
	Name    string `json:"Name"`
	Address string `json:"Address"`
}

type mailpitMessageDetail struct {
	ID      string           `json:"ID"`
	Subject string           `json:"Subject"`
	Text    string           `json:"Text"`
	HTML    string           `json:"HTML"`
	To      []mailpitAddress `json:"To"`
}

type mailpitHTMLCheckResponse struct {
	Total    mailpitHTMLCheckTotal     `json:"Total"`
	Warnings []mailpitHTMLCheckWarning `json:"Warnings"`
}

type mailpitHTMLCheckTotal struct {
	Nodes       int     `json:"Nodes"`
	Tests       int     `json:"Tests"`
	Supported   float64 `json:"Supported"`
	Partial     float64 `json:"Partial"`
	Unsupported float64 `json:"Unsupported"`
}

type mailpitHTMLCheckWarning struct {
	Slug        string                  `json:"Slug"`
	Title       string                  `json:"Title"`
	Description string                  `json:"Description"`
	Category    string                  `json:"Category"`
	URL         string                  `json:"URL"`
	Score       mailpitHTMLWarningScore `json:"Score"`
}

type mailpitHTMLWarningScore struct {
	Found       int     `json:"Found"`
	Supported   float64 `json:"Supported"`
	Partial     float64 `json:"Partial"`
	Unsupported float64 `json:"Unsupported"`
}

type mailpitLinkCheckResponse struct {
	Errors int                  `json:"Errors"`
	Links  []mailpitCheckedLink `json:"Links"`
}

type mailpitCheckedLink struct {
	URL        string `json:"URL"`
	StatusCode int    `json:"StatusCode"`
	Status     string `json:"Status"`
}

func newMailpitClient(baseURL string, client *http.Client) *mailpitClient {
	if client == nil {
		client = &http.Client{Timeout: mailpitHTTPTimeout}
	}
	return &mailpitClient{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		http:    client,
	}
}

func (c *mailpitClient) listMessages(ctx context.Context, limit int) ([]mailpitMessageSummary, error) {
	if limit <= 0 {
		limit = mailpitListLimit
	}
	var resp mailpitMessagesResponse
	endpoint := fmt.Sprintf("%s/api/v1/messages?limit=%d", c.baseURL, limit)
	if err := c.getJSON(ctx, endpoint, &resp); err != nil {
		return nil, err
	}
	return resp.Messages, nil
}

func (c *mailpitClient) getMessage(ctx context.Context, id string) (mailpitMessageDetail, error) {
	var resp mailpitMessageDetail
	endpoint := fmt.Sprintf("%s/api/v1/message/%s", c.baseURL, url.PathEscape(id))
	if err := c.getJSON(ctx, endpoint, &resp); err != nil {
		return mailpitMessageDetail{}, err
	}
	return resp, nil
}

func (c *mailpitClient) htmlCheck(ctx context.Context, id string) (mailpitHTMLCheckResponse, error) {
	var resp mailpitHTMLCheckResponse
	endpoint := fmt.Sprintf("%s/api/v1/message/%s/html-check", c.baseURL, url.PathEscape(id))
	if err := c.getJSON(ctx, endpoint, &resp); err != nil {
		return mailpitHTMLCheckResponse{}, err
	}
	return resp, nil
}

func (c *mailpitClient) linkCheck(ctx context.Context, id string) (mailpitLinkCheckResponse, error) {
	var resp mailpitLinkCheckResponse
	endpoint := fmt.Sprintf("%s/api/v1/message/%s/link-check", c.baseURL, url.PathEscape(id))
	if err := c.getJSON(ctx, endpoint, &resp); err != nil {
		return mailpitLinkCheckResponse{}, err
	}
	return resp, nil
}

func (c *mailpitClient) waitForMessage(
	ctx context.Context,
	timeout time.Duration,
	match func(mailpitMessageSummary) bool,
) (mailpitMessageSummary, error) {
	deadlineCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(mailpitPollInterval)
	defer ticker.Stop()

	for {
		msgs, err := c.listMessages(deadlineCtx, mailpitListLimit)
		if err == nil {
			for _, m := range msgs {
				if match(m) {
					return m, nil
				}
			}
		}
		select {
		case <-deadlineCtx.Done():
			if err != nil {
				return mailpitMessageSummary{}, fmt.Errorf("mailpit wait failed: %w", err)
			}
			return mailpitMessageSummary{}, errors.New("mailpit: timed out waiting for matching message")
		case <-ticker.C:
		}
	}
}

func (c *mailpitClient) getJSON(ctx context.Context, endpoint string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("mailpit build request: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("mailpit GET %s: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, mailpitMaxBodyBytes))
	if err != nil {
		return fmt.Errorf("mailpit read %s: %w", endpoint, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("mailpit GET %s: status %d: %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("mailpit decode %s: %w", endpoint, err)
	}
	return nil
}
