package main

import (
	"testing"
)

func TestExtractDomain(t *testing.T) {
	tests := []struct {
		input    string
		expected string
		wantErr  bool
	}{
		{"example.com", "example.com", false},
		{"http://example.com", "example.com", false},
		{"https://example.com/some/path?param=value#hash", "example.com", false},
		{"https://sub.domain.example.com:8080/test", "sub.domain.example.com", false},
		{"example.com:8443", "example.com", false},
		{"192.168.1.1", "192.168.1.1", false},
		{"http://192.168.1.1:8080/index.html", "192.168.1.1", false},
		{"[2001:db8::1]:8080", "2001:db8::1", false},
		{"http://[2001:db8::1]/path", "2001:db8::1", false},
		{"2001:db8::1", "2001:db8::1", false},
		{"example.com.", "example.com", false},
		{"https://example.com.", "example.com", false},
		{"   example.com   ", "example.com", false},
		{"", "", true},
		{"   ", "", true},
		{"https://", "", true},
	}

	for _, tt := range tests {
		got, err := extractDomain(tt.input)
		if (err != nil) != tt.wantErr {
			t.Errorf("extractDomain(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			continue
		}
		if got != tt.expected {
			t.Errorf("extractDomain(%q) = %q; want %q", tt.input, got, tt.expected)
		}
	}
}
