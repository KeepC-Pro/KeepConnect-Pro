package main

import "testing"

func TestParseVlessRealityURI(t *testing.T) {
	uri := "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&type=tcp&sni=www.cloudflare.com&pbk=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789&sid=a1b2c3d4&fp=chrome#KeepConnect"
	parsed, err := ParseVlessURI(uri)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if parsed.Port != 443 || parsed.Security != "reality" || parsed.SNI != "www.cloudflare.com" {
		t.Fatalf("unexpected parsed fields: %+v", parsed)
	}
	if parsed.Remarks != "KeepConnect" {
		t.Fatalf("expected remarks KeepConnect, got %q", parsed.Remarks)
	}
}

func TestParseVlessInvalidShortID(t *testing.T) {
	uri := "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=example.com&pbk=testkey&sid=zzzz"
	if _, err := ParseVlessURI(uri); err == nil {
		t.Fatal("expected error for non-hex reality shortId")
	}
}

func TestValidateXrayJSON(t *testing.T) {
	cfg := []byte(`{
		"inbounds": [{"tag": "socks", "protocol": "socks", "port": 10808}],
		"outbounds": [{
			"tag": "proxy",
			"protocol": "vless",
			"streamSettings": {
				"network": "xhttp",
				"security": "reality",
				"realitySettings": {
					"serverName": "example.com",
					"publicKey": "valid_public_key"
				}
			}
		}]
	}`)
	rep := ValidateXrayJSON(cfg)
	if !rep.Valid {
		t.Fatalf("expected valid report, got errors: %v", rep.Errors)
	}
	if len(rep.Outbounds) != 1 || rep.Outbounds[0].Protocol != "vless" {
		t.Fatalf("unexpected outbounds summary: %+v", rep.Outbounds)
	}
}
