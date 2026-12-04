# Regenerate the captured go-fdo message vectors of the unit tests from
# the transcripts in captures/, or check that they still match.
#
# Copyright (C) 2026 wolfSSL Inc.

TOP = ../..
OUT = $(TOP)/tests

all:
	python3 -I log2vectors.py captures $(OUT)

check:
	@rm -rf build && python3 -I log2vectors.py captures build >/dev/null && \
	    diff -u $(OUT)/to_vectors.h build/to_vectors.h && \
	    diff -u $(OUT)/di_vectors.h build/di_vectors.h && \
	    echo "vectors match the captures"

clean:
	rm -rf build

.PHONY: all check clean
