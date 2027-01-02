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

// validateMinIntervalSpec inspects the parsed 5-field cron bitmasks directly so burst
// patterns (< 15 minutes apart, including cross-hour and cross-midnight wrap-arounds)
// are rejected regardless of when the schedule is submitted.
func validateMinIntervalSpec(sched cron.Schedule) error {
	spec, ok := sched.(*cron.SpecSchedule)
	if !ok {
		return errors.New("format jadwal cron tidak didukung")
	}

	mins := make([]int, 0, 60)
	for m := 0; m < 60; m++ {
		if spec.Minute&(uint64(1)<<uint(m)) != 0 {
			mins = append(mins, m)
		}
	}
	if len(mins) == 0 {
		return errors.New("kolom menit pada cron tidak valid")
	}

	// Intra-hour gaps
	for i := 0; i+1 < len(mins); i++ {
		if time.Duration(mins[i+1]-mins[i])*time.Minute < MinScheduleInterval {
			return fmt.Errorf("interval jadwal minimal %d menit antar scan", int(MinScheduleInterval.Minutes()))
		}
	}

	// Cross-hour wrap-around gap (including 23 -> 0 across midnight)
	hours := make([]bool, 24)
	for h := 0; h < 24; h++ {
		if spec.Hour&(uint64(1)<<uint(h)) != 0 {
			hours[h] = true
		}
	}
	wrapGap := time.Duration((60-mins[len(mins)-1])+mins[0]) * time.Minute
	if wrapGap < MinScheduleInterval {
		for h := 0; h < 24; h++ {
			if hours[h] && hours[(h+1)%24] {
				return fmt.Errorf("interval jadwal minimal %d menit antar scan (termasuk lintas jam)", int(MinScheduleInterval.Minutes()))
			}
		}
	}
	return nil
}

// ValidateCronAndNext validates a standard 5-field UTC cron expression, enforces a safe
// minimum interval between consecutive runs independently of submission time, and returns
// the next scheduled run time.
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
	if err := validateMinIntervalSpec(sched); err != nil {
		return time.Time{}, err
	}

	next1 := sched.Next(now.UTC()).UTC()
	if next1.IsZero() {
		return time.Time{}, errors.New("ekspresi cron tidak menghasilkan jadwal eksekusi yang valid")
	}
	return next1, nil
}
