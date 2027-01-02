package schedule

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

// MinScheduleInterval prevents overly aggressive automated scans against target websites.
const MinScheduleInterval = 15 * time.Minute

var cronParser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)

// ValidateCronAndNext validates a standard 5-field UTC cron expression, enforces a safe
// minimum interval between consecutive runs, and returns the next scheduled run time.
func ValidateCronAndNext(expr string, now time.Time) (time.Time, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return time.Time{}, errors.New("ekspresi cron wajib diisi")
	}
	if len(trimmed) > 100 {
		return time.Time{}, errors.New("ekspresi cron terlalu panjang (maks 100 karakter)")
	}
	if strings.HasPrefix(trimmed, "@") {
		return time.Time{}, errors.New("gunakan format cron 5 kolom standar (menit jam hari bulan hari-minggu)")
	}
	fields := strings.Fields(trimmed)
	if len(fields) != 5 {
		return time.Time{}, errors.New("ekspresi cron harus terdiri dari 5 kolom standar UTC")
	}
	sched, err := cronParser.Parse(trimmed)
	if err != nil {
		return time.Time{}, fmt.Errorf("format cron tidak valid: %w", err)
	}

	base := now.UTC()
	next1 := sched.Next(base).UTC()
	if next1.IsZero() {
		return time.Time{}, errors.New("ekspresi cron tidak menghasilkan jadwal eksekusi yang valid")
	}

	// Check consecutive gaps so burst patterns like "1,5 * * * *" are rejected.
	cur := next1
	for i := 0; i < 4; i++ {
		nxt := sched.Next(cur).UTC()
		if nxt.IsZero() {
			break
		}
		if nxt.Sub(cur) < MinScheduleInterval {
			return time.Time{}, fmt.Errorf("interval jadwal minimal %d menit antar scan", int(MinScheduleInterval.Minutes()))
		}
		cur = nxt
	}

	return next1, nil
}
