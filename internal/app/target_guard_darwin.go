//go:build darwin

package app

// darwinTargetGuardOperator is a safe no-op backend on macOS where Windows
// Filtering Platform (WFP) does not exist. Routing rules and managed DNS still
// operate natively through BSD routes.
type darwinTargetGuardOperator struct{}

func defaultTargetGuardOperator() targetGuardOperator {
	return darwinTargetGuardOperator{}
}

func isNativeTargetGuardOperator(op targetGuardOperator) bool {
	return false
}

func (darwinTargetGuardOperator) Snapshot() ([]targetGuardFilter, error) {
	return nil, nil
}

func (darwinTargetGuardOperator) Replace([]targetGuardFilter) error {
	return nil
}
