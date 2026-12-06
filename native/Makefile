.PHONY: artifact static test release clean

artifact:
	cargo build --release
	@if [ -f target/release/libtls.so ]; then cp -f target/release/libtls.so libtls.so; fi
	@if [ -f target/release/libtls.dylib ]; then cp -f target/release/libtls.dylib libtls.dylib; fi
	@if [ -f target/release/tls.dll ]; then cp -f target/release/tls.dll tls.dll; fi
	$(MAKE) static

# libtls.a for `coil package --link-static tls=native/libtls.a`: cargo's
# staticlib pre-linked so only the coil_tls_* C API stays global (prelink.sh).
static:
	@if [ ! -f target/release/libtls.a ]; then cargo build --release; fi
	sh prelink.sh target/release/libtls.a libtls.a

test:
	cargo test

release:
	cargo build --release

clean:
	cargo clean
	rm -f libtls.so libtls.dylib tls.dll libtls.a
