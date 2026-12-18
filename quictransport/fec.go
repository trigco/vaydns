package quictransport

// Reed-Solomon over GF(256), Vandermonde coefficients: k data
// shards + m parity shards, any k of k+m reconstruct. Upstream a
// 1200B QUIC packet is ~10 fragments; at 10% fragment loss a single
// XOR parity still leaves ~26% packet loss, 3 parity leaves ~3%.

var gfExp [512]byte
var gfLog [256]byte

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[byte(x)] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func gfDiv(a, b byte) byte {
	if a == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])-int(gfLog[b])+255]
}

func gfPow(a byte, p int) byte {
	if p == 0 {
		return 1
	}
	return gfExp[(int(gfLog[a])*p)%255]
}

// coeff returns the Vandermonde coefficient for shard row, data col.
// Data rows are identity; parity row j (0-based) uses x=j+1 powers.
func coeff(row, col, k int) byte {
	if row < k {
		if row == col {
			return 1
		}
		return 0
	}
	return gfPow(byte(row-k+1), col)
}

// rsEncodeParity returns m parity shards (each size bytes) for data
// shards (each <= size bytes, zero padded).
func rsEncodeParity(data [][]byte, size, m int) [][]byte {
	k := len(data)
	out := make([][]byte, m)
	for j := 0; j < m; j++ {
		par := make([]byte, size)
		for i, d := range data {
			c := coeff(k+j, i, k)
			for b, v := range d {
				par[b] ^= gfMul(c, v)
			}
		}
		out[j] = par
	}
	return out
}

// rsDecode reconstructs all k data shards from the shards present
// (map row -> shard). Returns nil if fewer than k present.
func rsDecode(shards map[int][]byte, k, size int) [][]byte {
	if len(shards) < k {
		return nil
	}
	rows := make([]int, 0, k)
	for r := range shards {
		rows = append(rows, r)
		if len(rows) == k {
			break
		}
	}
	// Matrix A (k x k) and augmented shards; Gauss-Jordan invert.
	a := make([][]byte, k)
	for i, r := range rows {
		a[i] = make([]byte, k)
		for j := 0; j < k; j++ {
			a[i][j] = coeff(r, j, k)
		}
	}
	inv := make([][]byte, k)
	for i := range inv {
		inv[i] = make([]byte, k)
		inv[i][i] = 1
	}
	for col := 0; col < k; col++ {
		piv := -1
		for r := col; r < k; r++ {
			if a[r][col] != 0 {
				piv = r
				break
			}
		}
		if piv < 0 {
			return nil
		}
		a[col], a[piv] = a[piv], a[col]
		inv[col], inv[piv] = inv[piv], inv[col]
		d := a[col][col]
		for j := 0; j < k; j++ {
			a[col][j] = gfDiv(a[col][j], d)
			inv[col][j] = gfDiv(inv[col][j], d)
		}
		for r := 0; r < k; r++ {
			if r == col || a[r][col] == 0 {
				continue
			}
			f := a[r][col]
			for j := 0; j < k; j++ {
				a[r][j] ^= gfMul(f, a[col][j])
				inv[r][j] ^= gfMul(f, inv[col][j])
			}
		}
	}
	out := make([][]byte, k)
	for i := 0; i < k; i++ {
		shard := make([]byte, size)
		for j := 0; j < k; j++ {
			c := inv[i][j]
			if c == 0 {
				continue
			}
			src := shards[rows[j]]
			for b := 0; b < size && b < len(src); b++ {
				shard[b] ^= gfMul(c, src[b])
			}
		}
		out[i] = shard
	}
	return out
}
