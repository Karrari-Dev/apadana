package install

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func httpInstallRequest() Request {
	r := syntheticRequest()
	r.Origin = "http://panel.example.test:8080"
	r.ListenAddress = netip.MustParseAddrPort("0.0.0.0:8080")
	r.TLSCertificateFile, r.TLSPrivateKeyFile = "", ""
	return r
}

func TestInstallPanelTransportRequestModes(t *testing.T) {
	for _, name := range []string{"http-empty-pair", "http-omitted-pair", "https-required-pair", "https-missing-pair", "http-certificate-only", "http-key-only", "http-nonempty-pair", "https-certificate-only", "https-key-only", "http-null-pair", "http-partly-omitted", "http-default-port", "https-default-port", "unsupported-scheme", "missing-origin"} {
		t.Run(name, func(t *testing.T) {
			r := httpInstallRequest()
			want := false
			switch name {
			case "http-empty-pair", "http-omitted-pair":
				want = true
			case "https-required-pair":
				r, want = syntheticRequest(), true
			case "https-missing-pair":
				r.Origin = "https://panel.example.test:8080"
			case "http-certificate-only":
				r.TLSCertificateFile = "/root/optional-cert.pem"
			case "http-key-only":
				r.TLSPrivateKeyFile = "/root/optional-key.pem"
			case "http-nonempty-pair":
				r.TLSCertificateFile, r.TLSPrivateKeyFile = "/root/optional-cert.pem", "/root/optional-key.pem"
			case "https-certificate-only":
				r.Origin, r.TLSCertificateFile = "https://panel.example.test:8080", "/root/optional-cert.pem"
			case "https-key-only":
				r.Origin, r.TLSPrivateKeyFile = "https://panel.example.test:8080", "/root/optional-key.pem"
			case "http-default-port":
				r.Origin = "http://panel.example.test:80"
			case "https-default-port":
				r.Origin, r.TLSCertificateFile, r.TLSPrivateKeyFile = "https://panel.example.test:443", "/root/cert.pem", "/root/key.pem"
			case "unsupported-scheme":
				r.Origin = "ftp://panel.example.test:8080"
			case "missing-origin":
				r.Origin = ""
			}
			raw, err := json.Marshal(requestWire(r))
			if err != nil {
				t.Fatal("fixture request marshal failed")
			}
			var object map[string]json.RawMessage
			if json.Unmarshal(raw, &object) != nil {
				t.Fatal("fixture object failed")
			}
			switch name {
			case "http-omitted-pair", "https-missing-pair":
				delete(object, "tls_certificate_file")
				delete(object, "tls_private_key_file")
			case "http-partly-omitted":
				delete(object, "tls_private_key_file")
			case "http-null-pair":
				object["tls_certificate_file"], object["tls_private_key_file"] = json.RawMessage("null"), json.RawMessage("null")
			}
			raw, _ = json.Marshal(object)
			parsed, parseErr := parseRequest(raw)
			err = parseErr
			if (err == nil) != want {
				t.Fatal("transport optional-input contract violated")
			}
			if name == "http-omitted-pair" {
				expectedRequest, _ := validateRequest(r)
				expected, _ := json.Marshal(requestWire(expectedRequest))
				canonical, _ := json.Marshal(requestWire(parsed))
				if !bytes.Equal(expected, canonical) {
					t.Fatal("omitted HTTP TLS fields changed canonical intent")
				}
			}
		})
	}
}

func TestInstallHTTPSCanonicalRequestHasOnlyCurrentOwnerInputs(t *testing.T) {
	want := `{"operation_id":"07e20bd1-34c4-4782-b141-90363f767ec7","origin":"https://panel.example.test:8443","listen_address":"0.0.0.0:8443","setup_token_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","tls_certificate_file":"/root/tls.pem","tls_private_key_file":"/root/tls.key","release_proof_file":"/root/release.json","wireguard":{"pool":"10.52.0.0/24","server_address":"10.52.0.1","listen_port":51900,"endpoint":"vpn.example.test:51900","dns":["1.1.1.1"],"egress_interface":"ens3","routing":"masquerade"}}`
	r := syntheticRequest()
	got, err := json.Marshal(requestWire(r))
	if err != nil || string(got) != want {
		t.Fatal("existing HTTPS canonical bytes changed")
	}
	wanted := sha256.Sum256(append([]byte("apadana.install.request.v1\x00"), []byte(want)...))
	digest, err := planDigest(r, nil)
	if err != nil || digest != wanted {
		t.Fatal("existing HTTPS request hash domain changed")
	}
}

func TestInstallHTTPRenderHasOnlyActualInputsAndOutputs(t *testing.T) {
	for _, name := range []string{"two-inputs", "reject-tls-input-layout"} {
		t.Run(name, func(t *testing.T) {
			r, in, material := renderFixture(t)
			defer material.clear()
			r.Origin, r.ListenAddress, r.TLSCertificateFile, r.TLSPrivateKeyFile = "http://panel.example.test:8080", netip.MustParseAddrPort("0.0.0.0:8080"), "", ""
			if name == "two-inputs" {
				in.files = make([]inputFile, 1)
			}
			files, err := renderFiles(r, in, material, 45001, 45001)
			if name == "reject-tls-input-layout" {
				if err == nil {
					t.Fatal("HTTP accepted TLS inventory")
				}
				return
			}
			if err != nil {
				t.Fatal("HTTP renderer rejected actual two-input layout")
			}
			var api map[string]any
			found := false
			for i, file := range files {
				defer files[i].clear()
				if strings.HasSuffix(file.path, "/tls-certificate.pem") || strings.HasSuffix(file.path, "/tls-private.key") || strings.HasSuffix(file.path, "/issuer-ca.pem") {
					t.Fatal("HTTP generated absent or commercial material")
				}
				if file.path == configDirectory+"/panel-api.json" {
					found = json.Unmarshal(file.data, &api) == nil
				}
			}
			if !found || api["origin"] != r.Origin || api["tls_certificate_file"] != "" || api["tls_private_key_file"] != "" {
				t.Fatal("HTTP disk listener configuration incorrect")
			}
		})
	}
}
