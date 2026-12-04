// This test-only HTTP adapter exposes the same did:jwk resolver used by Signer.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/eclipse-xfsc/crypto-provider-service/v2/internal/service/signer/jwkvdr"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:18446", "test resolver listen address")
	flag.Parse()
	resolver := jwkvdr.New()
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/1.0/identifiers/", func(w http.ResponseWriter, r *http.Request) {
		did := strings.TrimPrefix(r.URL.Path, "/1.0/identifiers/")
		if !strings.HasPrefix(did, "did:jwk:") {
			http.Error(w, "this test resolver only supports did:jwk", http.StatusBadRequest)
			return
		}
		document, err := resolver.Read(did)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(struct {
			DIDDocument interface{} `json:"didDocument"`
		}{document.DIDDocument}); err != nil {
			log.Print(err)
		}
	})
	server := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServe())
}
