package observatory

import (
	"sync/atomic"

	"github.com/xtls/xray-core/common/errors"
)

type errorCollector struct {
	latest atomic.Pointer[errors.Error]
}

func (e *errorCollector) SubmitError(err error) {
	// Xray can report a late error while the HTTP client is already logging
	// the previous one. Base mutates its receiver, so publish a fresh snapshot.
	e.latest.Store(errors.New("underlying connection error").Base(err))
}

func newErrorCollector() *errorCollector {
	return &errorCollector{}
}

func (e *errorCollector) UnderlyingError() error {
	err := e.latest.Load()
	if err == nil {
		return errors.New("failed to produce report")
	}
	return err
}
