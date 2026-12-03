package pystr

import "time"

// Isoformat is datetime.isoformat() of the naive UTC time
// (datetime.now(timezone.utc).replace(tzinfo=None)): microseconds only
// when they are not zero.
func Isoformat(t time.Time) string {
	t = t.UTC()
	if t.Nanosecond()/1000 == 0 {
		return t.Format("2006-01-02T15:04:05")
	}
	return t.Format("2006-01-02T15:04:05.000000")
}

// IsoformatUTC is datetime.isoformat() of the aware UTC time
// (datetime.now(timezone.utc)).
func IsoformatUTC(t time.Time) string { return Isoformat(t) + "+00:00" }
