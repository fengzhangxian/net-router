package app

import "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

func sampleInterfaceTraffic() (map[string]uint64, error) {
	return sampleWindowsInterfaceTraffic()
}

// sampleWindowsInterfaceTraffic reads real InOctets + OutOctets for all Windows
// interfaces in a single native IP Helper API call (~0.2ms, no elevation needed).
func sampleWindowsInterfaceTraffic() (map[string]uint64, error) {
	rows, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormal)
	if err != nil {
		return nil, err
	}
	totals := make(map[string]uint64, len(rows))
	for i := range rows {
		r := &rows[i]
		// Skip NDIS Lightweight Filter (LWF) rows so a zero-octet filter entry
		// never overwrites the real adapter's InOctets + OutOctets counter.
		if r.InterfaceAndOperStatusFlags&winipcfg.IAOSFFilterInterface != 0 {
			continue
		}
		key := normalizeTrafficAdapterKey(r.InterfaceGUID.String())
		if key == "" {
			continue
		}
		sum := r.InOctets + r.OutOctets
		if prev, ok := totals[key]; !ok || sum > prev {
			totals[key] = sum
		}
	}
	return totals, nil
}
