package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/An-Drew5/go_/internal/server"
)

func TestDrainBeforeShutdownMarksUnreadyAndStopsSignalHandling(t *testing.T) {
	handler := server.NewHandler(nil, nil, time.Second)
	stopCalled := false
	waitCalled := false

	drainBeforeShutdown(handler, func() {
		stopCalled = true
	}, 5*time.Second, func(delay time.Duration) {
		waitCalled = true
		if !stopCalled {
			t.Fatal("signal handling was not stopped before the drain delay")
		}
		if delay != 5*time.Second {
			t.Fatalf("drain delay = %v, want 5s", delay)
		}

		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if recorder.Code != http.StatusServiceUnavailable {
			t.Fatalf("ready status during drain = %d, want 503", recorder.Code)
		}
	})

	if !stopCalled || !waitCalled {
		t.Fatal("shutdown drain did not stop signal handling and wait")
	}
}
