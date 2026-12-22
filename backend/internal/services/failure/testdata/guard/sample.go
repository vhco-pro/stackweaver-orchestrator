// Package guard breaks each rule of the guard test once, one per line.
package guard

import (
	"fmt"
	"log"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
)

func sample(err error, warnf struct{ warnf func(string, ...any) }) (string, error) {
	logger.Warnf("fine: %s", failure.Class(err))
	logger.Warnf("bad: %v", err)
	log.Println("bad", err)
	logger.Errorf("bad: %s", "read: "+err.Error())
	warnf.warnf("bad: %v", err)
	own := failure.New("bad: " + err.Error())
	_ = fmt.Sprintf("bad: %v", err)
	return "bad: " + err.Error(), own
}
