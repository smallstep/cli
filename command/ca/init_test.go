package ca

import (
	"reflect"
	"testing"

	kmsapi "go.step.sm/crypto/kms/apiv1"
	_ "go.step.sm/crypto/kms/azurekms"
)

func Test_processDNSValue(t *testing.T) {
	tests := []struct {
		name     string
		dnsValue string
		want     []string
		wantErr  bool
	}{

		{
			name:     "fail/empty",
			dnsValue: "",
			want:     nil,
			wantErr:  true,
		},
		{
			name:     "fail/empty-multiple",
			dnsValue: ",,",
			want:     nil,
			wantErr:  true,
		},
		{
			name:     "fail/dns",
			dnsValue: "ca.smallstep.com:8443",
			want:     nil,
			wantErr:  true,
		},
		{
			name:     "fail/ipv4",
			dnsValue: "127.0.0.1:8080",
			want:     nil,
			wantErr:  true,
		},
		{
			name:     "fail/ipv6",
			dnsValue: ":::1",
			want:     nil,
			wantErr:  true,
		},
		{
			name:     "ok/dns",
			dnsValue: "ca.smallstep.com",
			want:     []string{"ca.smallstep.com"},
			wantErr:  false,
		},
		{
			name:     "ok/multi-dns",
			dnsValue: "ca.smallstep.com,ca.localhost",
			want:     []string{"ca.smallstep.com", "ca.localhost"},
			wantErr:  false,
		},
		{
			name:     "ok/multi-dns-with-skip",
			dnsValue: "ca.smallstep.com,ca.localhost,,test.localhost",
			want:     []string{"ca.smallstep.com", "ca.localhost", "test.localhost"},
			wantErr:  false,
		},
		{
			name:     "ok/multi-space-dns",
			dnsValue: "ca.smallstep.com ca.localhost",
			want:     []string{"ca.smallstep.com", "ca.localhost"},
			wantErr:  false,
		},
		{
			name:     "ok/ipv4",
			dnsValue: "127.0.0.1",
			want:     []string{"127.0.0.1"},
			wantErr:  false,
		},
		{
			name:     "ok/multi-ipv4",
			dnsValue: "127.0.0.1,127.0.0.2",
			want:     []string{"127.0.0.1", "127.0.0.2"},
			wantErr:  false,
		},
		{
			name:     "ok/ipv6-no-brackets",
			dnsValue: "::1",
			want:     []string{"::1"},
			wantErr:  false,
		},
		{
			name:     "ok/multi-ipv6-no-brackets",
			dnsValue: "::1,::2",
			want:     []string{"::1", "::2"},
			wantErr:  false,
		},
		{
			name:     "ok/ipv6-with-brackets",
			dnsValue: "[::1]",
			want:     []string{"::1"},
			wantErr:  false,
		},
		{
			name:     "ok/multi-ipv6-with-brackets",
			dnsValue: "[::1] [::2]",
			want:     []string{"::1", "::2"},
			wantErr:  false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := processDNSValue(tt.dnsValue)
			if (err != nil) != tt.wantErr {
				t.Errorf("processDNSValue() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("processDNSValue() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_keySignatureAlgorithm(t *testing.T) {
	tests := []struct {
		name    string
		kty     string
		crv     string
		want    kmsapi.SignatureAlgorithm
		wantErr bool
	}{
		{"ok/default", "", "", kmsapi.ECDSAWithSHA384, false},
		{"ok/EC", "EC", "", kmsapi.ECDSAWithSHA384, false},
		{"ok/EC-P-256", "EC", "P-256", kmsapi.ECDSAWithSHA256, false},
		{"ok/EC-P-384", "EC", "P-384", kmsapi.ECDSAWithSHA384, false},
		{"ok/EC-P-521", "EC", "P-521", kmsapi.ECDSAWithSHA512, false},
		{"ok/P-256", "", "P-256", kmsapi.ECDSAWithSHA256, false},
		{"ok/OKP", "OKP", "", kmsapi.PureEd25519, false},
		{"ok/OKP-Ed25519", "OKP", "Ed25519", kmsapi.PureEd25519, false},
		{"ok/RSA", "RSA", "", kmsapi.SHA256WithRSA, false},
		{"fail/kty", "oct", "", 0, true},
		{"fail/EC-crv", "EC", "Ed25519", 0, true},
		{"fail/OKP-crv", "OKP", "P-256", 0, true},
		{"fail/RSA-crv", "RSA", "P-256", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := keySignatureAlgorithm(tt.kty, tt.crv)
			if (err != nil) != tt.wantErr {
				t.Fatalf("keySignatureAlgorithm() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("keySignatureAlgorithm() = %v, want %v", got, tt.want)
			}
		})
	}
}
