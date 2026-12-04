package kalkan

// Open loads the KalkanCrypt shared library and configures module options.
func Open(libName string, options ...Option) (*Module, error) {
	globalMu.Lock()
	defer globalMu.Unlock()

	h, err := dlOpen(libName)
	if err != nil {
		return nil, err
	}

	m := &Module{h: h}
	m.o.setDefaults()
	for _, op := range options {
		if op != nil {
			op(&m.o)
		}
	}
	return m, nil
}
