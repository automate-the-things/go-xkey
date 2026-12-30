// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package handlers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewAWSCredentialsHandler(t *testing.T) {
	handler := NewAWSCredentialsHandler("test-profile")

	if handler.Profile != "test-profile" {
		t.Errorf("Profile = %s, want test-profile", handler.Profile)
	}
	if handler.CredentialsPath != DefaultAWSCredentialsPath {
		t.Errorf("CredentialsPath = %s, want %s", handler.CredentialsPath, DefaultAWSCredentialsPath)
	}
	if handler.Name() != "aws-credentials" {
		t.Errorf("Name() = %s, want aws-credentials", handler.Name())
	}
	if !handler.IncludeExpiration {
		t.Error("IncludeExpiration should be true by default")
	}
}

func TestAWSCredentialsHandler_Handle(t *testing.T) {
	t.Run("nil token data", func(t *testing.T) {
		handler := NewAWSCredentialsHandler("default")
		err := handler.Handle(context.Background(), nil)

		if !errors.Is(err, ErrNilTokenResponse) {
			t.Errorf("Handle() error = %v, want ErrNilTokenResponse", err)
		}
	})

	t.Run("missing AWS credentials", func(t *testing.T) {
		handler := NewAWSCredentialsHandler("default")
		err := handler.Handle(context.Background(), &TokenData{})

		if !errors.Is(err, ErrAWSResponseMissingCredentials) {
			t.Errorf("Handle() error = %v, want ErrAWSResponseMissingCredentials", err)
		}
	})

	t.Run("empty access key", func(t *testing.T) {
		handler := NewAWSCredentialsHandler("default")
		data := &TokenData{
			AWSCredentials: &AWSCredentials{
				SecretAccessKey: "secret",
			},
		}

		err := handler.Handle(context.Background(), data)
		if !errors.Is(err, ErrAWSResponseMissingCredentials) {
			t.Errorf("Handle() error = %v, want ErrAWSResponseMissingCredentials", err)
		}
	})

	t.Run("empty profile", func(t *testing.T) {
		handler := &AWSCredentialsHandler{
			CredentialsPath: "/tmp/test",
			Profile:         "",
		}
		data := &TokenData{
			AWSCredentials: &AWSCredentials{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "secret",
			},
		}

		err := handler.Handle(context.Background(), data)
		if !errors.Is(err, ErrAWSProfileRequired) {
			t.Errorf("Handle() error = %v, want ErrAWSProfileRequired", err)
		}
	})

	t.Run("empty credentials path", func(t *testing.T) {
		handler := &AWSCredentialsHandler{
			CredentialsPath: "",
			Profile:         "default",
		}
		data := &TokenData{
			AWSCredentials: &AWSCredentials{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "secret",
			},
		}

		err := handler.Handle(context.Background(), data)
		if !errors.Is(err, ErrAWSCredentialsPathRequired) {
			t.Errorf("Handle() error = %v, want ErrAWSCredentialsPathRequired", err)
		}
	})

	t.Run("write new credentials file", func(t *testing.T) {
		tmpDir := t.TempDir()
		credPath := filepath.Join(tmpDir, "credentials")

		handler := NewAWSCredentialsHandler("default").WithPath(credPath)

		now := time.Now()
		data := &TokenData{
			AWSCredentials: &AWSCredentials{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
				SessionToken:    "FwoGZXIvYXdzEBYaDkExample",
				Expiration:      now,
				Region:          "us-east-1",
			},
		}

		err := handler.Handle(context.Background(), data)
		if err != nil {
			t.Errorf("Handle() error = %v, want nil", err)
		}

		// Read and verify the file
		content, err := os.ReadFile(credPath)
		if err != nil {
			t.Fatalf("Failed to read credentials file: %v", err)
		}

		contentStr := string(content)
		if !strings.Contains(contentStr, "[default]") {
			t.Error("Credentials file should contain [default] section")
		}
		if !strings.Contains(contentStr, "aws_access_key_id = AKIAIOSFODNN7EXAMPLE") {
			t.Error("Credentials file should contain access key")
		}
		if !strings.Contains(contentStr, "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY") {
			t.Error("Credentials file should contain secret key")
		}
		if !strings.Contains(contentStr, "aws_session_token = FwoGZXIvYXdzEBYaDkExample") {
			t.Error("Credentials file should contain session token")
		}
		if !strings.Contains(contentStr, "region = us-east-1") {
			t.Error("Credentials file should contain region")
		}

		// Check file permissions
		info, err := os.Stat(credPath)
		if err != nil {
			t.Fatalf("Failed to stat credentials file: %v", err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("Credentials file permissions = %o, want 0600", info.Mode().Perm())
		}
	})

	t.Run("update existing profile", func(t *testing.T) {
		tmpDir := t.TempDir()
		credPath := filepath.Join(tmpDir, "credentials")

		// Create initial file
		initialContent := `[default]
aws_access_key_id = OLD_KEY
aws_secret_access_key = OLD_SECRET

[other-profile]
aws_access_key_id = OTHER_KEY
aws_secret_access_key = OTHER_SECRET
`
		if err := os.WriteFile(credPath, []byte(initialContent), 0600); err != nil {
			t.Fatalf("Failed to write initial file: %v", err)
		}

		handler := NewAWSCredentialsHandler("default").WithPath(credPath)

		data := &TokenData{
			AWSCredentials: &AWSCredentials{
				AccessKeyID:     "ASIANEWKEY0000000001",
				SecretAccessKey: "NEW_SECRET",
				SessionToken:    "TmV3VG9rZW4=",
			},
		}

		err := handler.Handle(context.Background(), data)
		if err != nil {
			t.Errorf("Handle() error = %v, want nil", err)
		}

		content, err := os.ReadFile(credPath)
		if err != nil {
			t.Fatalf("Failed to read credentials file: %v", err)
		}

		contentStr := string(content)

		// Default profile should be updated
		if !strings.Contains(contentStr, "aws_access_key_id = ASIANEWKEY0000000001") {
			t.Error("Default profile should have new access key")
		}

		// Other profile should be preserved
		if !strings.Contains(contentStr, "[other-profile]") {
			t.Error("Other profile should be preserved")
		}
		if !strings.Contains(contentStr, "OTHER_KEY") {
			t.Error("Other profile credentials should be preserved")
		}
	})

	t.Run("add new profile", func(t *testing.T) {
		tmpDir := t.TempDir()
		credPath := filepath.Join(tmpDir, "credentials")

		// Create initial file
		initialContent := `[default]
aws_access_key_id = DEFAULT_KEY
aws_secret_access_key = DEFAULT_SECRET
`
		if err := os.WriteFile(credPath, []byte(initialContent), 0600); err != nil {
			t.Fatalf("Failed to write initial file: %v", err)
		}

		handler := NewAWSCredentialsHandler("new-profile").WithPath(credPath)

		data := &TokenData{
			AWSCredentials: &AWSCredentials{
				AccessKeyID:     "ASIANEWKEY0000000001",
				SecretAccessKey: "NEW_SECRET",
			},
		}

		err := handler.Handle(context.Background(), data)
		if err != nil {
			t.Errorf("Handle() error = %v, want nil", err)
		}

		content, err := os.ReadFile(credPath)
		if err != nil {
			t.Fatalf("Failed to read credentials file: %v", err)
		}

		contentStr := string(content)

		// Both profiles should exist
		if !strings.Contains(contentStr, "[default]") {
			t.Error("Default profile should be preserved")
		}
		if !strings.Contains(contentStr, "[new-profile]") {
			t.Error("New profile should be added")
		}
	})

	t.Run("without expiration", func(t *testing.T) {
		tmpDir := t.TempDir()
		credPath := filepath.Join(tmpDir, "credentials")

		handler := NewAWSCredentialsHandler("default").
			WithPath(credPath).
			WithExpiration(false)

		now := time.Now()
		data := &TokenData{
			AWSCredentials: &AWSCredentials{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "secret",
				Expiration:      now,
			},
		}

		err := handler.Handle(context.Background(), data)
		if err != nil {
			t.Errorf("Handle() error = %v, want nil", err)
		}

		content, err := os.ReadFile(credPath)
		if err != nil {
			t.Fatalf("Failed to read credentials file: %v", err)
		}

		if strings.Contains(string(content), "aws_credential_expiration") {
			t.Error("Credentials file should not contain expiration")
		}
	})

	t.Run("with region override", func(t *testing.T) {
		tmpDir := t.TempDir()
		credPath := filepath.Join(tmpDir, "credentials")

		handler := NewAWSCredentialsHandler("default").
			WithPath(credPath).
			WithRegion("eu-west-1")

		data := &TokenData{
			AWSCredentials: &AWSCredentials{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "secret",
				Region:          "us-east-1", // This should be overridden
			},
		}

		err := handler.Handle(context.Background(), data)
		if err != nil {
			t.Errorf("Handle() error = %v, want nil", err)
		}

		content, err := os.ReadFile(credPath)
		if err != nil {
			t.Fatalf("Failed to read credentials file: %v", err)
		}

		if !strings.Contains(string(content), "region = eu-west-1") {
			t.Error("Credentials file should contain overridden region")
		}
	})

	t.Run("creates directory if missing", func(t *testing.T) {
		tmpDir := t.TempDir()
		credPath := filepath.Join(tmpDir, "subdir", "credentials")

		handler := NewAWSCredentialsHandler("default").WithPath(credPath)

		data := &TokenData{
			AWSCredentials: &AWSCredentials{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "secret",
			},
		}

		err := handler.Handle(context.Background(), data)
		if err != nil {
			t.Errorf("Handle() error = %v, want nil", err)
		}

		if _, err := os.Stat(credPath); os.IsNotExist(err) {
			t.Error("Credentials file should exist")
		}
	})
}

// login runs one login over a file with the given content and returns the
// file it leaves. The credentials are fixed: a new key pair with neither a
// region nor an expiration, and the session token given.
func login(t *testing.T, profile, sessionToken, content string) string {
	t.Helper()
	credPath := filepath.Join(t.TempDir(), "credentials")
	if err := os.WriteFile(credPath, []byte(content), 0600); err != nil {
		t.Fatalf("write credentials: %v", err)
	}
	data := &TokenData{AWSCredentials: &AWSCredentials{
		AccessKeyID:     realAccessKeyID,
		SecretAccessKey: "NEW_SECRET",
		SessionToken:    sessionToken,
	}}
	if err := NewAWSCredentialsHandler(profile).WithPath(credPath).Handle(context.Background(), data); err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	got, err := os.ReadFile(credPath)
	if err != nil {
		t.Fatalf("read credentials: %v", err)
	}
	return string(got)
}

func TestAWSCredentialsHandler_PreservesOtherProfiles(t *testing.T) {
	const (
		oldKeys = "aws_access_key_id = OLD_KEY\naws_secret_access_key = OLD_SECRET\n"
		newKeys = "aws_access_key_id = " + realAccessKeyID + "\naws_secret_access_key = NEW_SECRET\n"
	)
	tests := []struct {
		name string
		// The file is before + header + oldKeys + after, and the login
		// writes the profile "work" that header opens.
		before, header, after string
	}{
		{
			name:   "commented header after the written profile",
			header: "[work]\n",
			after:  "\n[prod] # main account\naws_access_key_id = PROD_KEY\naws_secret_access_key = PROD_SECRET\n",
		},
		{
			name:   "commented header as the first section",
			before: "[prod] # main account\naws_access_key_id = PROD_KEY\naws_secret_access_key = PROD_SECRET\n\n",
			header: "[work]\n",
		},
		{
			name:   "commented header of the written profile as the first section",
			header: "[work] # main account\n",
			after:  "\n[prod]\naws_access_key_id = PROD_KEY\n",
		},
		{
			name:   "commented header of the written profile after another",
			before: "[prod]\naws_access_key_id = PROD_KEY\n\n",
			header: "[work]\t; main account\n",
		},
		{
			name:   "comment directly after the bracket and trailing white space",
			before: "[prod];main\naws_access_key_id = PROD_KEY\n",
			header: "[work]#main\n",
			after:  "[test] \t\naws_access_key_id = TEST_KEY\n",
		},
		{
			name:   "comments before, between and inside other profiles",
			before: "# my file\n\n; second line\n[zeta]\n# inside\naws_access_key_id=Z\n  ; indented\naws_secret_access_key   =   Z\n\n# between\n",
			header: "[work]\n",
			after:  "\n# between, again\n[alpha]\noutput = json\n# inside\nregion=eu-west-1\n# end",
		},
		{
			name:   "unknown keys, continuation lines and mixed line endings",
			before: "[zeta]\r\nregion = a\r\ns3 =\r\n  max_concurrent_requests = 20\r\n\r\n",
			header: "[work]\n",
			after:  "[alpha]\nnot a pair\naws_session_token = T\n",
		},
		{
			name:   "header with no closing bracket",
			header: "[work]\n",
			after:  "[prod\naws_access_key_id = PROD_KEY\naws_session_token = T\n",
		},
		{
			name:   "header with other text after the bracket",
			header: "[work]\n",
			after:  "[prod] main\naws_access_key_id = PROD_KEY\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := login(t, "work", "", tt.before+tt.header+oldKeys+tt.after)
			if want := tt.before + tt.header + newKeys + tt.after; got != want {
				t.Errorf("credentials file =\n%q\nwant\n%q", got, want)
			}
		})
	}
}

func TestAWSCredentialsHandler_EditsOwnProfile(t *testing.T) {
	const (
		newID     = "aws_access_key_id = " + realAccessKeyID + "\n"
		newSecret = "aws_secret_access_key = NEW_SECRET\n"
		newToken  = "aws_session_token = TmV3VG9rZW4=\n"
	)
	tests := []struct {
		name, token, content, want string
	}{
		{
			name:    "comments, blank lines and unknown keys stay in place",
			token:   "TmV3VG9rZW4=",
			content: "[work]\n# key\naws_access_key_id = OLD\n\noutput = json\n; secret\naws_secret_access_key = OLD\naws_session_token = OLD\ns3 =\n  max_concurrent_requests = 20\n# end\n",
			want:    "[work]\n# key\n" + newID + "\noutput = json\n; secret\n" + newSecret + newToken + "s3 =\n  max_concurrent_requests = 20\n# end\n",
		},
		{
			name:    "managed keys without a new value are removed",
			content: "[work]\naws_access_key_id = OLD\naws_secret_access_key = OLD\naws_session_token = STALE\nregion = eu-west-1\naws_credential_expiration = 2020-01-01T00:00:00Z\noutput = json\n",
			want:    "[work]\n" + newID + newSecret + "output = json\n",
		},
		{
			name:    "missing keys follow the last key and its continuation lines",
			token:   "TmV3VG9rZW4=",
			content: "[work]\ns3 =\n  max_concurrent_requests = 20\n\n# next\n[prod]\noutput = json\n",
			want:    "[work]\ns3 =\n  max_concurrent_requests = 20\n" + newID + newSecret + newToken + "\n# next\n[prod]\noutput = json\n",
		},
		{
			name:    "continuation lines of a replaced value go with it",
			content: "[work]\naws_access_key_id =\n  OLD\n# kept\n  OLD\naws_secret_access_key = OLD\n",
			want:    "[work]\n" + newID + "# kept\n" + newSecret,
		},
		{
			name:    "a managed key name inside another value stays",
			content: "[work]\nnote =\n  aws_session_token = text\naws_access_key_id = OLD\naws_secret_access_key = OLD\n",
			want:    "[work]\nnote =\n  aws_session_token = text\n" + newID + newSecret,
		},
		{
			name:    "indented keys",
			content: "[work]\n  aws_access_key_id = OLD\n  output = json\n  aws_secret_access_key = OLD\n",
			want:    "[work]\n  output = json\n" + newID + newSecret,
		},
		{
			name:    "other spellings and repeated keys",
			content: "[work]\nAWS_Access_Key_ID=OLD\naws_secret_access_key: OLD\naws_access_key_id = OLD2\n",
			want:    "[work]\n" + newID + newSecret,
		},
		{
			name:    "CRLF line endings",
			token:   "TmV3VG9rZW4=",
			content: "[work]\r\naws_access_key_id = OLD\r\naws_secret_access_key = OLD\r\n",
			want:    strings.ReplaceAll("[work]\n"+newID+newSecret+newToken, "\n", "\r\n"),
		},
		{
			name:    "replaced last line without a line break",
			content: "[work]\naws_access_key_id = OLD\naws_secret_access_key = OLD",
			want:    "[work]\n" + newID + strings.TrimSuffix(newSecret, "\n"),
		},
		{
			name:    "header as the last line without a line break",
			content: "[work]",
			want:    "[work]\n" + newID + newSecret,
		},
		{
			name:    "new profile after a last line without a line break",
			content: "[prod]\noutput = json",
			want:    "[prod]\noutput = json\n[work]\n" + newID + newSecret,
		},
		{
			name:    "new profile in a CRLF file",
			content: "[prod]\r\noutput = json\r\n",
			want:    strings.ReplaceAll("[prod]\noutput = json\n[work]\n"+newID+newSecret, "\n", "\r\n"),
		},
		{
			name: "empty file",
			want: "[work]\n" + newID + newSecret,
		},
		{
			name:    "every copy of a repeated profile gets the new credentials",
			content: "[work]\naws_access_key_id = OLD\naws_secret_access_key = OLD\n[prod]\naws_access_key_id = PROD_KEY\n[work] # again\noutput = json\naws_session_token = STALE\n",
			want:    "[work]\n" + newID + newSecret + "[prod]\naws_access_key_id = PROD_KEY\n[work] # again\noutput = json\n" + newID + newSecret,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := login(t, "work", tt.token, tt.content)
			if got != tt.want {
				t.Errorf("credentials file =\n%q\nwant\n%q", got, tt.want)
			}
			if again := login(t, "work", tt.token, got); again != got {
				t.Errorf("second login changed the file to\n%q\nwant\n%q", again, got)
			}
		})
	}
}

func TestAWSCredentialsHandler_IndentedHeader(t *testing.T) {
	const (
		oldKeys = "aws_access_key_id = OLD\naws_secret_access_key = OLD\n"
		newKeys = "aws_access_key_id = " + realAccessKeyID + "\naws_secret_access_key = NEW_SECRET\n"
	)
	tests := []struct {
		name, content, want string
	}{
		{
			name:    "inside a value of another profile",
			content: "[prod]\nnote =\n  [work]\n  aws_access_key_id = X\n",
			want:    "[prod]\nnote =\n  [work]\n  aws_access_key_id = X\n[work]\n" + newKeys,
		},
		{
			name:    "inside a value after a blank line",
			content: "[prod]\nnote = a\n\n  [work]\n  aws_access_key_id = X\n",
			want:    "[prod]\nnote = a\n\n  [work]\n  aws_access_key_id = X\n[work]\n" + newKeys,
		},
		{
			name:    "inside a value after comments",
			content: "[prod]\nnote = a\n# one\n  ; two\n\t[work]\n\taws_access_key_id = X\n",
			want:    "[prod]\nnote = a\n# one\n  ; two\n\t[work]\n\taws_access_key_id = X\n[work]\n" + newKeys,
		},
		{
			name:    "deeper than an indented key",
			content: "[prod]\n  note =\n    [work]\n  output = json\n",
			want:    "[prod]\n  note =\n    [work]\n  output = json\n[work]\n" + newKeys,
		},
		{
			name:    "no key before it in its section",
			content: "[prod]\n# empty\n  [work]\n" + oldKeys,
			want:    "[prod]\n# empty\n  [work]\n" + newKeys,
		},
		{
			name:    "a key only in the section before",
			content: "[test]\noutput = json\n[prod]\n  [work]\n" + oldKeys,
			want:    "[test]\noutput = json\n[prod]\n  [work]\n" + newKeys,
		},
		{
			name:    "a key before the first section",
			content: "output = json\n  [work]\n" + oldKeys,
			want:    "output = json\n  [work]\n" + newKeys,
		},
		{
			name:    "as deep as the last key",
			content: "[prod]\n  output = json\n  [work]\n" + oldKeys,
			want:    "[prod]\n  output = json\n  [work]\n" + newKeys,
		},
		{
			name:    "under an unmanaged key of the written profile",
			content: "[work]\nnote =\n  [x]\n  aws_access_key_id = X\n" + oldKeys,
			want:    "[work]\nnote =\n  [x]\n  aws_access_key_id = X\n" + newKeys,
		},
		{
			name:    "under an old value of a managed key",
			content: "[work]\naws_access_key_id =\n  [x]\n  OLD\naws_secret_access_key = OLD\naws_session_token = OLD\n  [x\noutput = json\n",
			want:    "[work]\n" + newKeys + "output = json\n",
		},
		{
			// With its indentation the header would continue the last
			// key added above it.
			name:    "opens a profile after keys added to the written one",
			content: "[work]\n  output = json\n\n  [prod] # main\n  aws_access_key_id = PROD_KEY\n",
			want:    "[work]\n  output = json\n" + newKeys + "\n[prod] # main\n  aws_access_key_id = PROD_KEY\n",
		},
		{
			name:    "opens a profile after an empty written one",
			content: "[work]\n\t[prod]\n\taws_access_key_id = PROD_KEY\n",
			want:    "[work]\n" + newKeys + "[prod]\n\taws_access_key_id = PROD_KEY\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := login(t, "work", "", tt.content)
			if got != tt.want {
				t.Errorf("credentials file =\n%q\nwant\n%q", got, tt.want)
			}
			if again := login(t, "work", "", got); again != got {
				t.Errorf("second login changed the file to\n%q\nwant\n%q", again, got)
			}
		})
	}
}

// The AWS CLI counts every character that Python calls white space as
// indentation, and counts characters, not bytes.
func TestAWSCredentialsHandler_UnicodeIndentation(t *testing.T) {
	const (
		oldKeys = "aws_access_key_id = OLD\naws_secret_access_key = OLD\n"
		newKeys = "aws_access_key_id = " + realAccessKeyID + "\naws_secret_access_key = NEW_SECRET\n"
	)

	tests := []struct {
		name, content, want string
	}{
		{
			name:    "key by U+00A0 and header by a space",
			content: "[prod]\n\u00a0output = json\n [work]\n" + oldKeys,
			want:    "[prod]\n\u00a0output = json\n [work]\n" + newKeys,
		},
		{
			name:    "key by a tab and header by U+2003",
			content: "[prod]\n\toutput = json\n\u2003[work]\n" + oldKeys,
			want:    "[prod]\n\toutput = json\n\u2003[work]\n" + newKeys,
		},
		{
			name:    "key by U+0085 and U+001C, header by U+001D and U+001E",
			content: "[prod]\n\u0085\x1coutput = json\n\x1d\x1e[work]\n" + oldKeys,
			want:    "[prod]\n\u0085\x1coutput = json\n\x1d\x1e[work]\n" + newKeys,
		},
		{
			name:    "value continued by U+00A0",
			content: "[prod]\nnote =\n\u00a0[work]\n\u00a0aws_access_key_id = X\n",
			want:    "[prod]\nnote =\n\u00a0[work]\n\u00a0aws_access_key_id = X\n[work]\n" + newKeys,
		},
		{
			name:    "value continued by U+2003",
			content: "[prod]\nnote =\n\u2003[work]\n\u2003aws_access_key_id = X\n",
			want:    "[prod]\nnote =\n\u2003[work]\n\u2003aws_access_key_id = X\n[work]\n" + newKeys,
		},
		{
			name:    "old value of a managed key continued by U+00A0",
			content: "[work]\naws_access_key_id =\n\u00a0OLD\naws_secret_access_key = OLD\n",
			want:    "[work]\n" + newKeys,
		},
		{
			name:    "line of only U+001F is blank",
			content: "[prod]\n  output = json\n\x1f\n  [work]\n" + oldKeys,
			want:    "[prod]\n  output = json\n\x1f\n  [work]\n" + newKeys,
		},
		{
			name:    "comment after U+001F",
			content: "[prod]\n  output = json\n\x1f# note\n  [work]\n" + oldKeys,
			want:    "[prod]\n  output = json\n\x1f# note\n  [work]\n" + newKeys,
		},
		{
			name:    "header after U+001F",
			content: "[prod]\n\x1f[work]\n" + oldKeys,
			want:    "[prod]\n\x1f[work]\n" + newKeys,
		},
		{
			name:    "U+001F between a managed key and its delimiter",
			content: "[work]\naws_access_key_id\x1f= OLD\naws_secret_access_key = OLD\n",
			want:    "[work]\n" + newKeys,
		},
		{
			// The whole character goes, not its first byte.
			name:    "header by U+2003 after keys added to the written profile",
			content: "[work]\n\u2003[prod]\n\u2003aws_access_key_id = PROD_KEY\n",
			want:    "[work]\n" + newKeys + "[prod]\n\u2003aws_access_key_id = PROD_KEY\n",
		},
		{
			// Python ends a line at the carriage return, so it is no
			// indentation of the header.
			name:    "carriage return before a header",
			content: "[prod]\noutput = json\n\r[work]\n" + oldKeys,
			want:    "[prod]\noutput = json\n\r[work]\n" + newKeys,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := login(t, "work", "", tt.content)
			if got != tt.want {
				t.Errorf("credentials file =\n%q\nwant\n%q", got, tt.want)
			}
			if again := login(t, "work", "", got); again != got {
				t.Errorf("second login changed the file to\n%q\nwant\n%q", again, got)
			}
		})
	}
}

// The AWS CLI opens the file as a text file, in which "\r\n", "\n" and a lone
// "\r" each end a line.
func TestAWSCredentialsHandler_LineEndings(t *testing.T) {
	const (
		newID     = "aws_access_key_id = " + realAccessKeyID
		newSecret = "aws_secret_access_key = NEW_SECRET"
		prodKeys  = "aws_access_key_id = PROD_KEY\naws_secret_access_key = PROD_SECRET\n"
	)

	tests := []struct {
		name, content, want string
	}{
		{
			name:    "header after a lone carriage return",
			content: "[work]\naws_access_key_id = OLD\n\u00a0\r[prod]\n" + prodKeys,
			want:    "[work]\n" + newID + "\n" + newSecret + "\n\u00a0\r[prod]\n" + prodKeys,
		},
		{
			name:    "every line ends in a lone carriage return",
			content: "[prod]\routput = json\r\r[work]\raws_access_key_id = OLD\r# note\raws_secret_access_key = OLD\r[test]\routput = text\r",
			want:    "[prod]\routput = json\r\r[work]\r" + newID + "\r# note\r" + newSecret + "\r[test]\routput = text\r",
		},
		{
			name:    "profile added to a file of lone carriage returns",
			content: "[prod]\routput = json\r",
			want:    "[prod]\routput = json\r[work]\r" + newID + "\r" + newSecret + "\r",
		},
		{
			name:    "mixed line endings",
			content: "[prod]\r\noutput = json\r[work]\naws_access_key_id = OLD\raws_session_token = OLD\n  OLD\r\noutput = text\r\r\n[test]\routput = text\n",
			want:    "[prod]\r\noutput = json\r[work]\n" + newID + "\routput = text\r" + newSecret + "\r\n\r\n[test]\routput = text\n",
		},
		{
			name:    "added lines end as the first line does",
			content: "[prod]\noutput = json\r",
			want:    "[prod]\noutput = json\r[work]\n" + newID + "\n" + newSecret + "\n",
		},
		{
			name:    "last line without an ending before an added profile",
			content: "[prod]\routput = json",
			want:    "[prod]\routput = json\r[work]\r" + newID + "\r" + newSecret + "\r",
		},
		{
			name:    "last line without an ending is a managed key",
			content: "[work]\raws_access_key_id = OLD\raws_secret_access_key = OLD",
			want:    "[work]\r" + newID + "\r" + newSecret,
		},
		{
			// "\r" before the blank line "\n" would make one ending of two.
			name:    "blank line after added lines",
			content: "[work]\raws_access_key_id = OLD\n\n[prod]\routput = json\r",
			want:    "[work]\r" + newID + "\n" + newSecret + "\n\n[prod]\routput = json\r",
		},
		{
			name:    "blank line after a removed key",
			content: "[work]\naws_access_key_id = OLD\naws_secret_access_key = OLD\raws_session_token = STALE\n\n[prod]\n" + prodKeys,
			want:    "[work]\n" + newID + "\n" + newSecret + "\r\n\n[prod]\n" + prodKeys,
		},
		{
			name:    "blank line after a removed key that follows a kept key",
			content: "[work]\naws_access_key_id = OLD\naws_secret_access_key = OLD\noutput = json\raws_session_token = STALE\n\n[prod]\n" + prodKeys,
			want:    "[work]\n" + newID + "\n" + newSecret + "\noutput = json\r\n\n[prod]\n" + prodKeys,
		},
		{
			name:    "blank line after a removed key with a continuation line",
			content: "[work]\naws_access_key_id = OLD\naws_secret_access_key = OLD\raws_session_token = STALE\n  STALE\n\n[prod]\n" + prodKeys,
			want:    "[work]\n" + newID + "\n" + newSecret + "\r\n\n[prod]\n" + prodKeys,
		},
		{
			name:    "only line without an ending",
			content: "[work]",
			want:    "[work]\n" + newID + "\n" + newSecret + "\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := login(t, "work", "", tt.content)
			if got != tt.want {
				t.Errorf("credentials file =\n%q\nwant\n%q", got, tt.want)
			}
			if again := login(t, "work", "", got); again != got {
				t.Errorf("second login changed the file to\n%q\nwant\n%q", again, got)
			}
		})
	}
}

// The AWS CLI ends the name of a section at the last closing bracket of the
// line.
func TestAWSCredentialsHandler_BracketInSectionName(t *testing.T) {
	const (
		oldKeys = "aws_access_key_id = OLD\naws_secret_access_key = OLD\n"
		newKeys = "aws_access_key_id = " + realAccessKeyID + "\naws_secret_access_key = NEW_SECRET\n"
	)

	tests := []struct {
		name, content, want string
	}{
		{
			name:    "name that starts with the profile",
			content: "[work]blue]\n" + oldKeys,
			want:    "[work]blue]\n" + oldKeys + "[work]\n" + newKeys,
		},
		{
			name:    "both sections in the file",
			content: "[work]blue]\n" + oldKeys + "[work]\n" + oldKeys,
			want:    "[work]blue]\n" + oldKeys + "[work]\n" + newKeys,
		},
		{
			name:    "bracket in the text after the name",
			content: "[work] # see [x]\n" + oldKeys,
			want:    "[work] # see [x]\n" + oldKeys + "[work]\n" + newKeys,
		},
		{
			name:    "two closing brackets",
			content: "[work]]\n" + oldKeys,
			want:    "[work]]\n" + oldKeys + "[work]\n" + newKeys,
		},
		{
			name:    "text without a bracket after the name",
			content: "[work] # main\n" + oldKeys,
			want:    "[work] # main\n" + newKeys,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := login(t, "work", "", tt.content)
			if got != tt.want {
				t.Errorf("credentials file =\n%q\nwant\n%q", got, tt.want)
			}
			if again := login(t, "work", "", got); again != got {
				t.Errorf("second login changed the file to\n%q\nwant\n%q", again, got)
			}
		})
	}
}

func TestAWSCredentialsHandler_UnreadableFile(t *testing.T) {
	// A directory in place of the file fails to read on every platform and
	// for every user, root included.
	credPath := t.TempDir()
	err := NewAWSCredentialsHandler("work").WithPath(credPath).
		Handle(context.Background(), &TokenData{AWSCredentials: validCredentials()})
	if !errors.Is(err, ErrAWSCredentialsRead) {
		t.Errorf("Handle() error = %v, want ErrAWSCredentialsRead", err)
	}
	if entries := dirEntries(t, credPath); len(entries) != 0 {
		t.Errorf("directory entries = %v, want none", entries)
	}
}

func TestExpandPath(t *testing.T) {
	// Pin HOME so the expansion target is deterministic and the assertion
	// does not depend on the environment the tests were launched from.
	home := t.TempDir()
	t.Setenv("HOME", home)

	tests := []struct {
		input    string
		expected string
	}{
		{"~/test", filepath.Join(home, "test")},
		{"~/.aws/credentials", filepath.Join(home, ".aws/credentials")},
		{"/absolute/path", "/absolute/path"},
		{"relative/path", "relative/path"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := expandPath(tt.input)
			if result != tt.expected {
				t.Errorf("expandPath(%s) = %s, want %s", tt.input, result, tt.expected)
			}
		})
	}
}

func TestAWSCredentialsHandler_Fluent(t *testing.T) {
	handler := NewAWSCredentialsHandler("default").
		WithPath("/custom/path").
		WithRegion("ap-southeast-1").
		WithExpiration(false)

	if handler.CredentialsPath != "/custom/path" {
		t.Errorf("CredentialsPath = %s, want /custom/path", handler.CredentialsPath)
	}
	if handler.Region != "ap-southeast-1" {
		t.Errorf("Region = %s, want ap-southeast-1", handler.Region)
	}
	if handler.IncludeExpiration {
		t.Error("IncludeExpiration should be false")
	}
}
