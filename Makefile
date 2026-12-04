# SPDX-License-Identifier: LGPL-2.1-or-later

.DELETE_ON_ERROR:
.PHONY: all collector multithread test clean

all: collector multithread

collector:
	$(MAKE) -C src/collector

multithread:
	$(MAKE) -C src/multithread

test:
	sh tests/run_all.sh 1

clean:
	$(MAKE) -C src/collector clean
	$(MAKE) -C src/multithread clean
