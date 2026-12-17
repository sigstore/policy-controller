package azure

import "testing"

func TestIsACR(t *testing.T) {
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"myregistry.azurecr.io", true},
		{"myregistry.azurecr.cn", true},
		{"myregistry.azurecr.us", true},
		{"https://myregistry.azurecr.io/myimage", true},
		{"myregistry.azurecr.io:443", true},
		{"docker.io", false},
		{"azurecr.io.example.com", false},
		{"myregistry.azurecr.io.example.com", false},
		{"notazurecr.io", false},
	} {
		if got := isACR(tc.url); got != tc.want {
			t.Errorf("isACR(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}
