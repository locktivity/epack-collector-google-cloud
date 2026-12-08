// Package googlecloud calls Google Cloud's REST APIs for the collector, one
// named operation per call, each sent through the client
// componentsdk.NewHTTPClient returns.
package googlecloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/locktivity/epack/componentsdk"
)

// APIHosts are the Google hosts the client sends the access token to.
var APIHosts = []string{
	"accesscontextmanager.googleapis.com",
	"apikeys.googleapis.com",
	"cloudasset.googleapis.com",
	"cloudidentity.googleapis.com",
	"cloudresourcemanager.googleapis.com",
	"compute.googleapis.com",
	"essentialcontacts.googleapis.com",
	"iam.googleapis.com",
	"iamcredentials.googleapis.com",
	"logging.googleapis.com",
	"monitoring.googleapis.com",
	"orgpolicy.googleapis.com",
	"securitycenter.googleapis.com",
	"securitycentermanagement.googleapis.com",
	"sqladmin.googleapis.com",
	"storage.googleapis.com",
	"sts.googleapis.com",
}

const (
	maxResponseBytes = 32 << 20
	maxErrorBytes    = 4 << 10
	// maxPages bounds a list's pages, so a service that keeps offering
	// another page cannot hold the run until its deadline.
	maxPages = 1000
)

// Client reads Google Cloud with one access token. It is safe for
// concurrent use.
type Client struct {
	http  *http.Client
	token string
}

// NewClient returns a client that sends token with every call.
func NewClient(httpClient *http.Client, token string) *Client {
	return &Client{http: httpClient, token: token}
}

// Get sends a GET named op to rawURL and decodes the JSON response into out.
func (c *Client) Get(ctx context.Context, op, rawURL string, out any) error {
	_, err := c.do(ctx, op, http.MethodGet, rawURL, nil, out)
	return err
}

// Post sends a read made with POST, such as getIamPolicy, named op.
func (c *Client) Post(ctx context.Context, op, rawURL string, body, out any) error {
	_, err := c.do(ctx, op, http.MethodPost, rawURL, body, out)
	return err
}

// Validator is an answer that can say what it lacks. Get and Post call
// Validate on the answer they decoded, and return its error as an
// invalid_response error tied to the call, or a not_read one for an
// Unreadable error.
type Validator interface {
	Validate() error
}

// Unreadable is the error for an answer that holds a value the collector
// cannot evaluate, such as a setting Google's documentation does not
// describe. What the answer feeds is left out with a not_read gap rather
// than an invalid_response one.
type Unreadable struct {
	Problem string
}

func (u Unreadable) Error() string { return u.Problem }

// TooLarge is the error for a list the collector stops reading at its own
// limit. What the list feeds is left out with a too_large gap.
type TooLarge struct {
	Problem string
}

func (t TooLarge) Error() string { return t.Problem }

// answerError ties what an answer lacks, or holds that the collector cannot
// evaluate, to the call that returned it.
func answerError(resp *http.Response, op string, err error) error {
	var u Unreadable
	if errors.As(err, &u) {
		return componentsdk.ResponseError(resp, componentsdk.CodeError(componentsdk.CodeNotRead, fmt.Errorf("%s: the response %s", op, u.Problem)))
	}
	var t TooLarge
	if errors.As(err, &t) {
		return componentsdk.ResponseError(resp, componentsdk.CodeError(componentsdk.CodeTooLarge, fmt.Errorf("%s: %s", op, t.Problem)))
	}
	return componentsdk.ResponseError(resp, invalidResponse(op, err.Error()))
}

// List reads every page of a Google list and passes each item to each. Each
// page holds its items under key, and a page with none leaves the key out,
// as Google's APIs do for an empty list, so a missing key reads as no items
// on that page. The next page comes from nextPageToken. A token already
// followed stops the list with an error rather than looping until the
// deadline. An error from each says what the item lacks, and List returns
// it as an invalid_response error tied to the call.
func (c *Client) List(ctx context.Context, op, rawURL, key string, each func(json.RawMessage) error) error {
	return c.ListChecked(ctx, op, rawURL, key, each, nil)
}

// ListChecked is List with a check of the whole list once its last page is
// read, such as an item every such list holds. An error from check says
// what the list lacks, and ListChecked returns it as an invalid_response
// error tied to the call.
func (c *Client) ListChecked(ctx context.Context, op, rawURL, key string, each func(json.RawMessage) error, check func() error) error {
	var tied func(func(error) error) error
	if check != nil {
		tied = func(func(error) error) error { return check() }
	}
	return c.list(ctx, op, rawURL, key, func(raw json.RawMessage, _ func(error) error) error { return each(raw) }, tied)
}

// ListTying is List whose each also gets tie, which ties an error about one
// item, such as a field it lacks that only some values need, to the call
// that returned the item. A value left out over that item then names the
// call, while the rest of the list is still read.
// check, when given, is ListChecked's, and gets the last page's tie, which
// an empty list has too.
func (c *Client) ListTying(ctx context.Context, op, rawURL, key string, each func(raw json.RawMessage, tie func(error) error) error, check func(tie func(error) error) error) error {
	return c.list(ctx, op, rawURL, key, each, check)
}

func (c *Client) list(ctx context.Context, op, rawURL, key string, each func(json.RawMessage, func(error) error) error, check func(func(error) error) error) error {
	seen := map[string]bool{}
	token := ""
	for page := 0; ; page++ {
		if page == maxPages {
			return componentsdk.CodeError(componentsdk.CodeTooLarge, fmt.Errorf("%s: more than %d pages", op, maxPages))
		}
		pageURL, err := withQuery(rawURL, "pageToken", token)
		if err != nil {
			return err
		}
		var body map[string]json.RawMessage
		resp, err := c.do(ctx, op, http.MethodGet, pageURL, nil, &body)
		if err != nil {
			return err
		}
		tie := func(err error) error { return answerError(resp, op, err) }
		if raw, ok := body[key]; ok && string(raw) != "null" {
			var pageItems []json.RawMessage
			if err := json.Unmarshal(raw, &pageItems); err != nil {
				return componentsdk.ResponseError(resp, invalidResponse(op, "holds "+key+" that is not a list"))
			}
			for _, item := range pageItems {
				if err := each(item, tie); err != nil {
					return answerError(resp, op, err)
				}
			}
		}
		var next string
		if raw, ok := body["nextPageToken"]; ok && string(raw) != "null" {
			if err := json.Unmarshal(raw, &next); err != nil {
				return componentsdk.ResponseError(resp, invalidResponse(op, "holds a nextPageToken that is not a string"))
			}
		}
		if next == "" {
			if check != nil {
				if err := check(tie); err != nil {
					return answerError(resp, op, err)
				}
			}
			return nil
		}
		if seen[next] {
			return componentsdk.ResponseError(resp, invalidResponse(op, "repeats a page token"))
		}
		seen[next] = true
		token = next
	}
}

// PostList is List for a list read with POST, such as Cloud Logging's
// entries.list, whose next page is asked for with pageToken in the body.
// body returns the request for a page token, "" for the first page.
func (c *Client) PostList(ctx context.Context, op, rawURL, key string, body func(pageToken string) any, each func(json.RawMessage) error) error {
	seen := map[string]bool{}
	token := ""
	for page := 0; ; page++ {
		if page == maxPages {
			return componentsdk.CodeError(componentsdk.CodeTooLarge, fmt.Errorf("%s: more than %d pages", op, maxPages))
		}
		var answer map[string]json.RawMessage
		resp, err := c.do(ctx, op, http.MethodPost, rawURL, body(token), &answer)
		if err != nil {
			return err
		}
		if raw, ok := answer[key]; ok && string(raw) != "null" {
			var pageItems []json.RawMessage
			if err := json.Unmarshal(raw, &pageItems); err != nil {
				return componentsdk.ResponseError(resp, invalidResponse(op, "holds "+key+" that is not a list"))
			}
			for _, item := range pageItems {
				if err := each(item); err != nil {
					return answerError(resp, op, err)
				}
			}
		}
		var next string
		if raw, ok := answer["nextPageToken"]; ok && string(raw) != "null" {
			if err := json.Unmarshal(raw, &next); err != nil {
				return componentsdk.ResponseError(resp, invalidResponse(op, "holds a nextPageToken that is not a string"))
			}
		}
		if next == "" {
			return nil
		}
		if seen[next] {
			return componentsdk.ResponseError(resp, invalidResponse(op, "repeats a page token"))
		}
		seen[next] = true
		token = next
	}
}

// Pages reads every page of a Google list whose items are not one list,
// such as Compute Engine's aggregated lists, which group them by scope, and
// passes each page's body to each. An error from each says what the page
// lacks or holds, and Pages returns it tied to the call.
func (c *Client) Pages(ctx context.Context, op, rawURL string, each func(map[string]json.RawMessage) error) error {
	seen := map[string]bool{}
	token := ""
	for page := 0; ; page++ {
		if page == maxPages {
			return componentsdk.CodeError(componentsdk.CodeTooLarge, fmt.Errorf("%s: more than %d pages", op, maxPages))
		}
		pageURL, err := withQuery(rawURL, "pageToken", token)
		if err != nil {
			return err
		}
		var body map[string]json.RawMessage
		resp, err := c.do(ctx, op, http.MethodGet, pageURL, nil, &body)
		if err != nil {
			return err
		}
		if err := each(body); err != nil {
			return answerError(resp, op, err)
		}
		var next string
		if raw, ok := body["nextPageToken"]; ok && string(raw) != "null" {
			if err := json.Unmarshal(raw, &next); err != nil {
				return componentsdk.ResponseError(resp, invalidResponse(op, "holds a nextPageToken that is not a string"))
			}
		}
		if next == "" {
			return nil
		}
		if seen[next] {
			return componentsdk.ResponseError(resp, invalidResponse(op, "repeats a page token"))
		}
		seen[next] = true
		token = next
	}
}

func withQuery(rawURL, name, value string) (string, error) {
	if value == "" {
		return rawURL, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set(name, value)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// do sends one call named op and decodes the JSON response into out. It
// sends no X-Goog-User-Project header: with one, Cloud Storage requires
// serviceusage.services.use on that project, and a service account's calls
// bill to its own project without it.
func (c *Client) do(ctx context.Context, op, method, rawURL string, body, out any) (*http.Response, error) {
	ctx = componentsdk.WithOperation(ctx, componentsdk.Operation{Name: op, Safe: true, Permission: permissions[op]})
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return send(c.http, req, op, out)
}

func send(client *http.Client, req *http.Request, op string, out any) (*http.Response, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, withoutPath(req, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBytes))
		return resp, componentsdk.ResponseError(resp, &APIError{StatusCode: resp.StatusCode, Reason: reason(raw), Header: resp.Header, securityCenterOff: securityCenterOff(resp.StatusCode, raw)})
	}
	if out == nil {
		return resp, nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(out); err != nil {
		return resp, componentsdk.ResponseError(resp, fmt.Errorf("%s: decoding the response: %w", op, err))
	}
	if v, ok := out.(Validator); ok {
		if err := v.Validate(); err != nil {
			return resp, answerError(resp, op, err)
		}
	}
	return resp, nil
}

// withoutPath returns a failed call's error with the request's path and
// query left out of its URL, since they name the project, and a gap's
// detail must not below the audit level.
func withoutPath(req *http.Request, err error) error {
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		return err
	}
	return &url.Error{Op: urlErr.Op, URL: req.URL.Scheme + "://" + req.URL.Host, Err: urlErr.Err}
}

// googleError is the error body Google's APIs send: a status and, in the
// newer APIs, an ErrorInfo detail whose reason says why, such as
// SERVICE_DISABLED or IAM_PERMISSION_DENIED. Cloud Storage sends its reason
// under errors instead.
type googleError struct {
	Error struct {
		Status  string `json:"status"`
		Details []struct {
			Type   string `json:"@type"`
			Reason string `json:"reason"`
		} `json:"details"`
		Errors []struct {
			Reason string `json:"reason"`
		} `json:"errors"`
	} `json:"error"`
}

// reason reads Google's reason code from an error body: the ErrorInfo
// reason, else Cloud Storage's, else the status, or an OAuth error code. It never returns the
// message, which can name the project and the principal.
func reason(body []byte) string {
	var e googleError
	if json.Unmarshal(body, &e) != nil {
		// The Security Token Service answers as OAuth 2.0 does, with the
		// error code alone under error, such as invalid_grant.
		var oauth struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &oauth) != nil {
			return ""
		}
		return oauth.Error
	}
	for _, d := range e.Error.Details {
		if strings.HasSuffix(d.Type, "google.rpc.ErrorInfo") && d.Reason != "" {
			return d.Reason
		}
	}
	if len(e.Error.Errors) > 0 && e.Error.Errors[0].Reason != "" {
		return e.Error.Errors[0].Reason
	}
	return e.Error.Status
}

// VendorCode reads Google's reason code from a failed response, for
// componentsdk.HTTPOptions.VendorCode.
func VendorCode(_ *http.Response, body []byte) string {
	return reason(body)
}

// APIError is a response whose status is not 200.
type APIError struct {
	StatusCode int
	Reason     string
	Header     http.Header
	// securityCenterOff marks Security Command Center's answer for a
	// project where it isn't on, which carries no reason code.
	securityCenterOff bool
}

func (e *APIError) Error() string {
	if e.Reason == "" {
		return fmt.Sprintf("Google returned status %d", e.StatusCode)
	}
	return fmt.Sprintf("Google returned status %d (%s)", e.StatusCode, e.Reason)
}

// HTTPStatus and HTTPHeader let componentsdk.Classify give the error its
// code, such as permission_denied for a 403 or rate_limited for a 429.
func (e *APIError) HTTPStatus() int         { return e.StatusCode }
func (e *APIError) HTTPHeader() http.Header { return e.Header }

// SecurityCenterOff reports whether err is Security Command Center's
// answer for a project where neither its Standard nor its Premium tier is
// on: a 400 INVALID_ARGUMENT whose message says its Legacy tier was
// disabled, with no reason code.
func SecurityCenterOff(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.securityCenterOff
}

func securityCenterOff(status int, body []byte) bool {
	if status != http.StatusBadRequest {
		return false
	}
	var e struct {
		Error struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		} `json:"error"`
	}
	return json.Unmarshal(body, &e) == nil && e.Error.Status == "INVALID_ARGUMENT" &&
		strings.Contains(e.Error.Message, "Security Command Center Legacy has been permanently disabled")
}

// ServiceDisabled reports whether err is Google's answer that the API is
// turned off for the project the call reads.
func ServiceDisabled(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Reason == "SERVICE_DISABLED"
}

func invalidResponse(op, problem string) error {
	return componentsdk.CodeError(componentsdk.CodeInvalidResponse, fmt.Errorf("%s: the response %s", op, problem))
}
