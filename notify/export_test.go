package notify

// Build and NormalizeCRLF expose the message encoder to the external test
// package, so what reaches DATA can be pinned without a server in between.
var NormalizeCRLF = normalizeCRLF

// Build is build for a test: the encoder cannot fail on a buffer, so a failure
// is a bug the test run should stop on.
func Build(from string, msg Message) []byte {
	raw, err := build(from, msg)
	if err != nil {
		panic(err)
	}

	return raw
}
