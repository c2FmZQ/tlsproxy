// MIT License
//
// Copyright (c) 2026 TTBT Enterprises LLC
// Copyright (c) 2026 Robin Thellend <rthellend@rthellend.com>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package deviceauth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"rsc.io/qr"
)

// Flow runs the whole device authorization flow: it starts the request,
// shows the verification URL to the user, optionally opens a browser, and
// waits for the access token.
type Flow struct {
	// Client is used for all the requests.
	Client *http.Client
	// DeviceAuthEndpoint and TokenEndpoint are the OIDC server endpoints,
	// e.g. from Discover.
	DeviceAuthEndpoint string
	TokenEndpoint      string
	ClientID           string
	Scopes             []string

	// Out receives the instructions for the user.
	Out io.Writer
	// Err receives warnings.
	Err io.Writer
	// ShowQR shows a QR code of the verification URL.
	ShowQR bool
	// Browser is the command used to open the verification URL. See
	// LaunchBrowser. If empty, no browser is opened.
	Browser string
	// OpenBrowser opens the verification URL with Browser. If nil,
	// LaunchBrowser is used.
	OpenBrowser func(browser, verifyURL string) error
}

// Token runs the flow and returns the access token.
func (f *Flow) Token(ctx context.Context) (string, error) {
	reqCtx, reqCancel := context.WithTimeout(ctx, 30*time.Second)
	authResp, err := Request(reqCtx, f.Client, f.DeviceAuthEndpoint, f.ClientID, f.Scopes)
	reqCancel()
	if err != nil {
		return "", err
	}
	verifyURL, err := authResp.VerifyURL()
	if err != nil {
		return "", err
	}

	if f.ShowQR {
		if err := WriteQRCode(f.Out, verifyURL); err != nil {
			fmt.Fprintf(f.Err, "Warning: could not render QR code: %v\n", err)
		}
	}
	if len(f.Scopes) > 0 {
		fmt.Fprintf(f.Out, "Requesting access to: %s\n", strings.Join(f.Scopes, ","))
	}
	fmt.Fprintf(f.Out, "Open this URL and enter %s as User Code to authorize access:\n\n  %s\n\n", authResp.UserCode, verifyURL)

	if f.Browser != "" {
		open := f.OpenBrowser
		if open == nil {
			open = LaunchBrowser
		}
		if err := open(f.Browser, verifyURL); err != nil {
			fmt.Fprintf(f.Err, "Warning: %s: %v\n", f.Browser, err)
		}
	}

	return PollToken(ctx, f.Client, f.TokenEndpoint, f.ClientID, authResp)
}

// BrowserDisabled reports whether a browser command means "don't open a
// browser": empty, or "none".
func BrowserDisabled(spec string) bool {
	s := strings.TrimSpace(spec)
	return s == "" || strings.EqualFold(s, "none")
}

// buildBrowserArgs constructs the command arguments for a single browser
// candidate, expanding "%s" placeholders with verifyURL (per the $BROWSER
// convention) or appending verifyURL if no placeholder is present.
func buildBrowserArgs(fields []string, verifyURL string) []string {
	var args []string
	substituted := false
	for _, arg := range fields[1:] {
		if strings.Contains(arg, "%s") {
			arg = strings.ReplaceAll(arg, "%s", verifyURL)
			substituted = true
		}
		args = append(args, arg)
	}
	if !substituted {
		args = append(args, verifyURL)
	}
	return args
}

// LaunchBrowser starts a browser command asynchronously so it does not block
// token polling. browserSpec may contain whitespace-separated arguments (with
// optional "%s" URL substitution) and, following the $BROWSER convention, OS
// path-list-separated fallback commands.
func LaunchBrowser(browserSpec, verifyURL string) error {
	var lastErr error
	for candidate := range strings.SplitSeq(browserSpec, string(os.PathListSeparator)) {
		fields := strings.Fields(candidate)
		if len(fields) == 0 {
			continue
		}
		bin, err := exec.LookPath(fields[0])
		if err != nil {
			lastErr = err
			continue
		}
		cmd := exec.Command(bin, buildBrowserArgs(fields, verifyURL)...)
		if err := cmd.Start(); err != nil {
			lastErr = err
			continue
		}
		go cmd.Wait()
		return nil
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("empty browser command %q", browserSpec)
}

// WriteQRCode renders text as a compact half-block Unicode QR code with
// explicit black-on-white ANSI colors so it scans reliably on both light and
// dark terminal backgrounds.
func WriteQRCode(w io.Writer, text string) error {
	code, err := qr.Encode(text, qr.L)
	if err != nil {
		return err
	}
	const (
		quiet = 2
		fgBg  = "\x1b[30;107m" // black foreground on bright white background
		reset = "\x1b[0m"
	)
	var sb strings.Builder
	for y := -quiet; y < code.Size+quiet; y += 2 {
		sb.WriteString(fgBg)
		for x := -quiet; x < code.Size+quiet; x++ {
			top := code.Black(x, y)
			bottom := false
			if y+1 < code.Size+quiet {
				bottom = code.Black(x, y+1)
			}
			switch {
			case top && bottom:
				sb.WriteRune('█')
			case top && !bottom:
				sb.WriteRune('▀')
			case !top && bottom:
				sb.WriteRune('▄')
			default:
				sb.WriteRune(' ')
			}
		}
		sb.WriteString(reset)
		sb.WriteByte('\n')
	}
	_, err = io.WriteString(w, sb.String())
	return err
}
