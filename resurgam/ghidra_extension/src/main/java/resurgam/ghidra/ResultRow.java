/*
 * Licensed under the Apache License, Version 2.0.
 */
package resurgam.ghidra;

import java.util.List;

record ResultRow(List<String> cells, String address, String detail) {
	ResultRow {
		cells = List.copyOf(cells);
		address = address == null || address.isBlank() ? null : address;
	}
}
