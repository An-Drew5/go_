package vuln

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateRequest(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   Request
		want    Request
		wantErr error
	}{
		{
			name:  "valid npm",
			input: Request{Ecosystem: " npm ", Name: " lodash ", Version: " 4.17.20 "},
			want:  Request{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},
		},
		{
			name:    "missing ecosystem",
			input:   Request{Name: "lodash", Version: "4.17.20"},
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "unsupported ecosystem",
			input:   Request{Ecosystem: "RubyGems", Name: "rails", Version: "7"},
			wantErr: ErrUnsupportedEcosystem,
		},
		{
			name:    "missing name",
			input:   Request{Ecosystem: "npm", Version: "4.17.20"},
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "missing version",
			input:   Request{Ecosystem: "Go", Name: "example.com/pkg"},
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "ecosystem too long",
			input:   Request{Ecosystem: strings.Repeat("x", ecosystemMaxLength+1), Name: "pkg", Version: "1"},
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "name too long",
			input:   Request{Ecosystem: "npm", Name: strings.Repeat("x", nameMaxLength+1), Version: "1"},
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "version too long",
			input:   Request{Ecosystem: "npm", Name: "pkg", Version: strings.Repeat("x", versionMaxLength+1)},
			wantErr: ErrInvalidRequest,
		},
		{
			name:    "control character in name",
			input:   Request{Ecosystem: "npm", Name: "bad\nname", Version: "1"},
			wantErr: ErrInvalidRequest,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := ValidateRequest(tt.input)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("ValidateRequest() error = %v, want %v", err, tt.wantErr)
				}
				var validationErr *ValidationError
				if !errors.As(err, &validationErr) {
					t.Fatalf("ValidateRequest() error = %T, want *ValidationError", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateRequest() unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("ValidateRequest() = %#v, want %#v", got, tt.want)
			}
		})
	}
}
