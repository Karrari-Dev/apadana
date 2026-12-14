package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"log/syslog"
	"net"
	"os"
	"syscall"
	"time"
)

var seatHookWait = 5 * time.Second

type seatVerdict struct {
	Allow  bool
	Reason string
}

func judgeSeat(status int, err error, wait time.Duration) seatVerdict {
	switch {
	case err == nil && status >= 200 && status < 300:
		return seatVerdict{Allow: true}
	case err == nil && status == 409:
		return seatVerdict{Reason: "refused: connection limit reached"}
	case err == nil && status == 404:
		return seatVerdict{Reason: "refused: the panel does not know this user or node"}
	case err == nil:
		return seatVerdict{Reason: fmt.Sprintf("refused: the panel answered HTTP %d", status)}
	case errors.Is(err, errSeatSetup):
		return seatVerdict{Reason: "refused: node agent config unreadable"}
	case panelSilent(err):
		return seatVerdict{Allow: true, Reason: fmt.Sprintf("allowed on the node's own limits: the panel did not answer within %s (%s)", wait, silentKind(err))}
	default:
		return seatVerdict{Reason: "refused: panel request failed (" + err.Error() + ")"}
	}
}

func panelSilent(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func silentKind(err error) string {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "unreachable"
	default:
		return "timeout"
	}
}

func SeatHook(ctx context.Context, username, protocol, instance string) int {
	status, err := seatRequest(ctx, username, protocol, instance, false, seatHookWait)
	verdict := judgeSeat(status, err, seatHookWait)
	if verdict.Reason != "" {
		seatLog(fmt.Sprintf("seat user=%s protocol=%s instance=%s %s", username, protocol, instance, verdict.Reason))
	}
	if verdict.Allow {
		return 0
	}
	return 1
}

func seatLog(line string) {
	if writer, err := syslog.New(syslog.LOG_NOTICE|syslog.LOG_DAEMON, "apadana-seat"); err == nil {
		_ = writer.Notice(line)
		_ = writer.Close()
		return
	}
	fmt.Fprintln(os.Stderr, "apadana-seat: "+line)
}
