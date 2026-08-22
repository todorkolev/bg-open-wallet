package main

import (
	"log"
	"net/http"
	"os"
	"time"

	transparency "bg.openwallet/services/transparency-service"
)

func main() {
	root, address, witnessEndpoint := os.Getenv("BGOW_TRANSPARENCY_ROOT"), os.Getenv("BGOW_TRANSPARENCY_LISTEN"), os.Getenv("BGOW_WITNESS_ENDPOINT")
	if root == "" || address == "" || witnessEndpoint == "" {
		log.Fatal("BGOW_TRANSPARENCY_ROOT, BGOW_TRANSPARENCY_LISTEN, and BGOW_WITNESS_ENDPOINT are required")
	}
	httpClient := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	witnessClient, err := transparency.NewWitnessClient(witnessEndpoint, httpClient)
	if err != nil {
		log.Fatal(err)
	}
	publisher, err := transparency.OpenPublisher(root, witnessClient, time.Now)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Addr: address, Handler: transparency.NewRuntimeHandler(publisher), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second}
	log.Fatal(server.ListenAndServe())
}
