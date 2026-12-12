package main

import "testing"

func TestValidateConfig(t *testing.T) {
	cases := []struct {
		name    string
		cfg     bridgeConfig
		wantErr bool
	}{
		{
			name: "missing TLS and auth fails closed",
			cfg: bridgeConfig{
				listen:   "127.0.0.1:3868",
				gmlcAddr: "127.0.0.1:8080",
			},
			wantErr: true,
		},
		{
			name: "missing auth token fails closed",
			cfg: bridgeConfig{
				listen:   "127.0.0.1:3868",
				gmlcAddr: "127.0.0.1:8080",
				certFile: "server.crt",
				keyFile:  "server.key",
				caFile:   "ca.crt",
			},
			wantErr: true,
		},
		{
			name: "missing CA fails closed",
			cfg: bridgeConfig{
				listen:    "127.0.0.1:3868",
				gmlcAddr:  "127.0.0.1:8080",
				certFile:  "server.crt",
				keyFile:   "server.key",
				authToken: "secret",
			},
			wantErr: true,
		},
		{
			name: "insecure-dev refused on wildcard listen",
			cfg: bridgeConfig{
				listen:      ":3868",
				gmlcAddr:    "127.0.0.1:8080",
				insecureDev: true,
			},
			wantErr: true,
		},
		{
			name: "insecure-dev refused on wildcard gmlc",
			cfg: bridgeConfig{
				listen:      "127.0.0.1:3868",
				gmlcAddr:    "0.0.0.0:8080",
				insecureDev: true,
			},
			wantErr: true,
		},
		{
			name: "insecure-dev permitted on loopback addresses",
			cfg: bridgeConfig{
				listen:      "127.0.0.1:3868",
				gmlcAddr:    "127.0.0.1:8080",
				insecureDev: true,
			},
			wantErr: false,
		},
		{
			name: "full TLS and auth permitted on non-loopback",
			cfg: bridgeConfig{
				listen:    ":3868",
				gmlcAddr:  ":8080",
				certFile:  "server.crt",
				keyFile:   "server.key",
				caFile:    "ca.crt",
				authToken: "secret",
			},
			wantErr: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateConfig(tc.cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
