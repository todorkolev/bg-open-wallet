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

	transparency "bg.openwallet/services/transparency-service"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	root, address, witnessEndpoint := os.Getenv("BGOW_TRANSPARENCY_ROOT"), os.Getenv("BGOW_TRANSPARENCY_LISTEN"), os.Getenv("BGOW_WITNESS_ENDPOINT")
	if root == "" || address == "" || witnessEndpoint == "" {
		return errors.New("BGOW_TRANSPARENCY_ROOT, BGOW_TRANSPARENCY_LISTEN, and BGOW_WITNESS_ENDPOINT are required")
	}
	serverTLS, err := transparency.BuildServerTLSConfig(address, transparency.ServerTLSConfigFromEnv())
	if err != nil {
		return err
	}
	httpClient, err := transparency.NewWitnessHTTPClient(witnessEndpoint, 15*time.Second, transparency.WitnessTLSConfigFromEnv())
	if err != nil {
		return err
	}
	witnessClient, err := transparency.NewWitnessClient(witnessEndpoint, httpClient)
	if err != nil {
		return err
	}
	publisher, err := transparency.OpenPublisher(root, witnessClient, time.Now)
	if err != nil {
		return err
	}
	defer publisher.Close()
	if _, err := publisher.Recover(); err != nil {
		return err
	}
	if err := publisher.PurgeJournals(time.Now()); err != nil {
		return err
	}
	server := &http.Server{
		Addr:              address,
		Handler:           transparency.NewRuntimeHandler(publisher),
		TLSConfig:         serverTLS,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      40 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	purgeTicker := time.NewTicker(time.Hour)
	defer purgeTicker.Stop()
	go func() {
		for {
			select {
			case <-stop.Done():
				return
			case now := <-purgeTicker.C:
				if err := publisher.PurgeJournals(now); err != nil {
					log.Printf("transparency journal maintenance: %v", err)
				}
			}
		}
	}()
	result := make(chan error, 1)
	go func() {
		if serverTLS != nil {
			result <- server.ListenAndServeTLS("", "")
		} else {
			result <- server.ListenAndServe()
		}
	}()
	select {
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
