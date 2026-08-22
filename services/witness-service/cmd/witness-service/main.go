package main

import (
	"log"
	"net/http"
	"os"
	"time"

	witness "bg.openwallet/services/witness-service"
)

func main() {
	root := os.Getenv("BGOW_WITNESS_ARCHIVE_ROOT")
	address := os.Getenv("BGOW_WITNESS_LISTEN")
	if root == "" || address == "" {
		log.Fatal("BGOW_WITNESS_ARCHIVE_ROOT and BGOW_WITNESS_LISTEN are required")
	}
	archive, err := witness.OpenArchive(root)
	if err != nil {
		log.Fatal(err)
	}
	runtime := &witness.RuntimeVerifier{Archive: archive, Now: time.Now}
	server := &http.Server{Addr: address, Handler: witness.NewRuntimeHandler(runtime), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second}
	log.Fatal(server.ListenAndServe())
}
