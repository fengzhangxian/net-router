package app

type fakeTargetGuardOperator struct {
	filters                 []targetGuardFilter
	snapshotErr, replaceErr error
	writes                  int
}

func (f *fakeTargetGuardOperator) Snapshot() ([]targetGuardFilter, error) {
	return append([]targetGuardFilter(nil), f.filters...), f.snapshotErr
}

func (f *fakeTargetGuardOperator) Replace(plan []targetGuardFilter) error {
	f.writes++
	if f.replaceErr != nil {
		return f.replaceErr
	}
	f.filters = append([]targetGuardFilter(nil), plan...)
	return nil
}
