package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	witness "bg.openwallet/services/witness-service"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	root := os.Getenv("BGOW_WITNESS_ARCHIVE_ROOT")
	address := os.Getenv("BGOW_WITNESS_LISTEN")
	if root == "" || address == "" {
		return errors.New("BGOW_WITNESS_ARCHIVE_ROOT and BGOW_WITNESS_LISTEN are required")
	}
	pins, err := witness.ParseTrustPins(os.Getenv("BGOW_WITNESS_TRUST_PINS"))
	if err != nil {
		return err
	}
	archive, err := witness.OpenArchive(root)
	if err != nil {
		return err
	}
	defer archive.Close()
	if err := archive.PurgeJournals(time.Now()); err != nil {
		return err
	}
	runtime := witness.NewRuntimeVerifier(archive, time.Now, pins)
	server := &http.Server{Addr: address, Handler: witness.NewRuntimeHandler(runtime), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second}
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- server.ListenAndServe() }()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			if err := archive.PurgeJournals(now); err != nil {
				log.Printf("witness journal maintenance: %v", err)
			}
		case err := <-result:
			return err
		case <-stop.Done():
			cancel()
			ctx, release := context.WithTimeout(context.Background(), 25*time.Second)
			defer release()
			if err := server.Shutdown(ctx); err != nil {
				_ = server.Close()
				return err
			}
			if err := <-result; !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		}
	}
}
