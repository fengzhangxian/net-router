package app

import "errors"

type fakeStartup struct {
	enabled bool
	calls   int
	fail    bool
}

func (s *fakeStartup) Enabled() (bool, error) { return s.enabled, nil }
func (s *fakeStartup) SetEnabled(value bool) error {
	s.calls++
	if s.fail {
		return errors.New("simulated startup failure")
	}
	s.enabled = value
	return nil
}
