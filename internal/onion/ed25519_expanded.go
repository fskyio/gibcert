// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 FSKY <development@fsky.io>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package onion

import (
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math/bits"
)

// Constant-time Ed25519 signing from an expanded 64-byte private key
// (32-byte little-endian scalar || 32-byte nonce prefix), as stored in Tor v3
// hs_ed25519_secret_key files. Go's crypto/ed25519 only accepts 32-byte seeds,
// from which a Tor expanded key cannot be recovered.
//
// Field elements live in GF(2^255 - 19) using five 51-bit limbs. Curve points
// use extended twisted Edwards coordinates (X:Y:Z:T) with the complete unified
// addition formula (add-2008-hwcd-3). All scalar operations execute fixed-length
// loops with constant-time selections and no secret-dependent branches or tables.

const mask51 = (uint64(1) << 51) - 1

// fe represents an element of GF(2^255 - 19) in radix 2^51.
type fe [5]uint64

// feZero and feOne are additive and multiplicative identities in GF(p).
var (
	feZero = fe{0, 0, 0, 0, 0}
	feOne  = fe{1, 0, 0, 0, 0}
)

// feTwoD is 2*d mod (2^255 - 19), where d = -121665 / 121666 mod p.
// 2*d = 0x2406d9dc56dffce7198e80f2eef3d13000e0149a8283b156ebd69b9426b2f159.
var feTwoD = feFromBytes([32]byte{
	0x59, 0xf1, 0xb2, 0x26, 0x94, 0x9b, 0xd6, 0xeb,
	0x56, 0xb1, 0x83, 0x82, 0x9a, 0x14, 0xe0, 0x00,
	0x30, 0xd1, 0xf3, 0xee, 0xf2, 0x80, 0x8e, 0x19,
	0xe7, 0xfc, 0xdf, 0x56, 0xdc, 0xd9, 0x06, 0x24,
})

// edBasepoint is the RFC 8032 Ed25519 basepoint B in extended coordinates.
var edBasepoint = func() extPoint {
	bx := feFromBytes([32]byte{
		0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9,
		0xb2, 0xa7, 0x25, 0x95, 0x60, 0xc7, 0x2c, 0x69,
		0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0,
		0xfe, 0x53, 0x6e, 0xcd, 0xd3, 0x36, 0x69, 0x21,
	})
	by := feFromBytes([32]byte{
		0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
		0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
		0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
		0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
	})
	return extPoint{x: bx, y: by, z: feOne, t: feMul(bx, by)}
}()

// groupOrderL is the Ed25519 subgroup order L = 2^252 + 27742317777372353535851937790883648493
// in four little-endian uint64 limbs.
var groupOrderL = [4]uint64{
	0x5812631a5cf5d3ed,
	0x14def9dea2f79cd6,
	0x0000000000000000,
	0x1000000000000000,
}

func feFromBytes(b [32]byte) fe {
	l0 := binary.LittleEndian.Uint64(b[0:8])
	l1 := binary.LittleEndian.Uint64(b[6:14]) >> 3
	l2 := binary.LittleEndian.Uint64(b[12:20]) >> 6
	l3 := binary.LittleEndian.Uint64(b[19:27]) >> 1
	l4 := binary.LittleEndian.Uint64(b[24:32]) >> 12
	return fe{
		l0 & mask51,
		l1 & mask51,
		l2 & mask51,
		l3 & mask51,
		l4 & mask51,
	}
}

func feCarry(h fe) fe {
	c := h[0] >> 51
	h[0] &= mask51
	h[1] += c
	c = h[1] >> 51
	h[1] &= mask51
	h[2] += c
	c = h[2] >> 51
	h[2] &= mask51
	h[3] += c
	c = h[3] >> 51
	h[3] &= mask51
	h[4] += c
	c = h[4] >> 51
	h[4] &= mask51
	h[0] += c * 19
	c = h[0] >> 51
	h[0] &= mask51
	h[1] += c
	return h
}

func feAdd(a, b fe) fe {
	return feCarry(fe{
		a[0] + b[0],
		a[1] + b[1],
		a[2] + b[2],
		a[3] + b[3],
		a[4] + b[4],
	})
}

func feSub(a, b fe) fe {
	// Add 2*p = (2^52 - 38) + sum_{i=1..4} (2^52 - 2)*2^(51*i) to prevent underflow.
	return feCarry(fe{
		(a[0] + 0xfffffffffffda) - b[0],
		(a[1] + 0xffffffffffffe) - b[1],
		(a[2] + 0xffffffffffffe) - b[2],
		(a[3] + 0xffffffffffffe) - b[3],
		(a[4] + 0xffffffffffffe) - b[4],
	})
}

type u128 struct {
	lo, hi uint64
}

func mulAdd128(acc u128, x, y uint64) u128 {
	hi, lo := bits.Mul64(x, y)
	lo, c := bits.Add64(acc.lo, lo, 0)
	hi, _ = bits.Add64(acc.hi, hi, c)
	return u128{lo: lo, hi: hi}
}

func addU64To128(acc u128, v uint64) u128 {
	lo, c := bits.Add64(acc.lo, v, 0)
	return u128{lo: lo, hi: acc.hi + c}
}

func feMul(a, b fe) fe {
	b1_19 := b[1] * 19
	b2_19 := b[2] * 19
	b3_19 := b[3] * 19
	b4_19 := b[4] * 19

	var r0, r1, r2, r3, r4 u128
	r0 = mulAdd128(r0, a[0], b[0])
	r0 = mulAdd128(r0, a[1], b4_19)
	r0 = mulAdd128(r0, a[2], b3_19)
	r0 = mulAdd128(r0, a[3], b2_19)
	r0 = mulAdd128(r0, a[4], b1_19)

	r1 = mulAdd128(r1, a[0], b[1])
	r1 = mulAdd128(r1, a[1], b[0])
	r1 = mulAdd128(r1, a[2], b4_19)
	r1 = mulAdd128(r1, a[3], b3_19)
	r1 = mulAdd128(r1, a[4], b2_19)

	r2 = mulAdd128(r2, a[0], b[2])
	r2 = mulAdd128(r2, a[1], b[1])
	r2 = mulAdd128(r2, a[2], b[0])
	r2 = mulAdd128(r2, a[3], b4_19)
	r2 = mulAdd128(r2, a[4], b3_19)

	r3 = mulAdd128(r3, a[0], b[3])
	r3 = mulAdd128(r3, a[1], b[2])
	r3 = mulAdd128(r3, a[2], b[1])
	r3 = mulAdd128(r3, a[3], b[0])
	r3 = mulAdd128(r3, a[4], b4_19)

	r4 = mulAdd128(r4, a[0], b[4])
	r4 = mulAdd128(r4, a[1], b[3])
	r4 = mulAdd128(r4, a[2], b[2])
	r4 = mulAdd128(r4, a[3], b[1])
	r4 = mulAdd128(r4, a[4], b[0])

	var out fe
	c := (r0.lo >> 51) | (r0.hi << 13)
	out[0] = r0.lo & mask51

	r1 = addU64To128(r1, c)
	c = (r1.lo >> 51) | (r1.hi << 13)
	out[1] = r1.lo & mask51

	r2 = addU64To128(r2, c)
	c = (r2.lo >> 51) | (r2.hi << 13)
	out[2] = r2.lo & mask51

	r3 = addU64To128(r3, c)
	c = (r3.lo >> 51) | (r3.hi << 13)
	out[3] = r3.lo & mask51

	r4 = addU64To128(r4, c)
	c = (r4.lo >> 51) | (r4.hi << 13)
	out[4] = r4.lo & mask51

	out[0] += c * 19
	c = out[0] >> 51
	out[0] &= mask51
	out[1] += c
	return out
}

func feSqr(a fe) fe {
	return feMul(a, a)
}

// feInvert computes a^(p-2) mod p = a^(2^255 - 21) mod p.
func feInvert(z fe) fe {
	t0 := feSqr(z)
	t1 := feSqr(feSqr(t0))
	t1 = feMul(z, t1)
	t0 = feMul(t0, t1)
	t2 := feSqr(t0)
	t1 = feMul(t1, t2)
	t2 = feSqr(t1)
	for i := 1; i < 5; i++ {
		t2 = feSqr(t2)
	}
	t1 = feMul(t2, t1)
	t2 = feSqr(t1)
	for i := 1; i < 10; i++ {
		t2 = feSqr(t2)
	}
	t2 = feMul(t2, t1)
	t3 := feSqr(t2)
	for i := 1; i < 20; i++ {
		t3 = feSqr(t3)
	}
	t2 = feMul(t3, t2)
	t2 = feSqr(t2)
	for i := 1; i < 10; i++ {
		t2 = feSqr(t2)
	}
	t1 = feMul(t2, t1)
	t2 = feSqr(t1)
	for i := 1; i < 50; i++ {
		t2 = feSqr(t2)
	}
	t2 = feMul(t2, t1)
	t3 = feSqr(t2)
	for i := 1; i < 100; i++ {
		t3 = feSqr(t3)
	}
	t2 = feMul(t3, t2)
	t2 = feSqr(t2)
	for i := 1; i < 50; i++ {
		t2 = feSqr(t2)
	}
	t1 = feMul(t2, t1)
	t1 = feSqr(t1)
	for i := 1; i < 5; i++ {
		t1 = feSqr(t1)
	}
	return feMul(t1, t0)
}

func feSelect(a, b fe, cond uint64) fe {
	mask := -cond // 0 when cond==0, all-ones when cond==1
	return fe{
		a[0] ^ (mask & (a[0] ^ b[0])),
		a[1] ^ (mask & (a[1] ^ b[1])),
		a[2] ^ (mask & (a[2] ^ b[2])),
		a[3] ^ (mask & (a[3] ^ b[3])),
		a[4] ^ (mask & (a[4] ^ b[4])),
	}
}

func feToBytes(a fe) [32]byte {
	a = feCarry(feCarry(a))

	// Reduce canonically mod p = 2^255 - 19: compute t = a + 19 - 2^255, and
	// select t iff a + 19 >= 2^255 (q == 1).
	t0 := a[0] + 19
	c := t0 >> 51
	t0 &= mask51
	t1 := a[1] + c
	c = t1 >> 51
	t1 &= mask51
	t2 := a[2] + c
	c = t2 >> 51
	t2 &= mask51
	t3 := a[3] + c
	c = t3 >> 51
	t3 &= mask51
	t4 := a[4] + c
	q := t4 >> 51
	t4 &= mask51

	r := feSelect(a, fe{t0, t1, t2, t3, t4}, q)

	var out [32]byte
	binary.LittleEndian.PutUint64(out[0:8], r[0]|(r[1]<<51))
	binary.LittleEndian.PutUint64(out[8:16], (r[1]>>13)|(r[2]<<38))
	binary.LittleEndian.PutUint64(out[16:24], (r[2]>>26)|(r[3]<<25))
	binary.LittleEndian.PutUint64(out[24:32], (r[3]>>39)|(r[4]<<12))
	return out
}

// extPoint represents an Edwards25519 point in extended coordinates (X:Y:Z:T).
type extPoint struct {
	x, y, z, t fe
}

func pointIdentity() extPoint {
	return extPoint{x: feZero, y: feOne, z: feOne, t: feZero}
}

// pointAdd implements the complete unified addition formula (add-2008-hwcd-3),
// valid for all pairs of points on Ed25519 including P == Q and P == O.
func pointAdd(p1, p2 extPoint) extPoint {
	a := feMul(feSub(p1.y, p1.x), feSub(p2.y, p2.x))
	b := feMul(feAdd(p1.y, p1.x), feAdd(p2.y, p2.x))
	c := feMul(feMul(p1.t, feTwoD), p2.t)
	d := feMul(feAdd(p1.z, p1.z), p2.z)
	e := feSub(b, a)
	f := feSub(d, c)
	g := feAdd(d, c)
	h := feAdd(b, a)
	return extPoint{
		x: feMul(e, f),
		y: feMul(g, h),
		t: feMul(e, h),
		z: feMul(f, g),
	}
}

func pointSelect(a, b extPoint, cond uint64) extPoint {
	return extPoint{
		x: feSelect(a.x, b.x, cond),
		y: feSelect(a.y, b.y, cond),
		z: feSelect(a.z, b.z, cond),
		t: feSelect(a.t, b.t, cond),
	}
}

// scalarBaseMult computes [scalar]B in constant time for any 32-byte little-endian scalar.
func scalarBaseMult(scalar [32]byte) extPoint {
	acc := pointIdentity()
	cur := edBasepoint
	for i := 0; i < 256; i++ {
		bit := uint64((scalar[i/8] >> uint(i%8)) & 1)
		sum := pointAdd(acc, cur)
		acc = pointSelect(acc, sum, bit)
		cur = pointAdd(cur, cur)
	}
	return acc
}

func encodePoint(p extPoint) [32]byte {
	zInv := feInvert(p.z)
	x := feToBytes(feMul(p.x, zInv))
	y := feToBytes(feMul(p.y, zInv))
	y[31] |= (x[0] & 1) << 7
	return y
}

// reduce512ModL reduces a 512-bit little-endian unsigned integer modulo L in
// constant time using fixed-iteration binary long division. Because L < 2^253,
// 2*L < 2^254 fits inside four uint64 limbs without carry out of limb 3.
func reduce512ModL(x [8]uint64) [4]uint64 {
	var rem [4]uint64
	for bit := 511; bit >= 0; bit-- {
		inBit := (x[bit/64] >> uint(bit%64)) & 1
		rem[3] = (rem[3] << 1) | (rem[2] >> 63)
		rem[2] = (rem[2] << 1) | (rem[1] >> 63)
		rem[1] = (rem[1] << 1) | (rem[0] >> 63)
		rem[0] = (rem[0] << 1) | inBit

		d0, b := bits.Sub64(rem[0], groupOrderL[0], 0)
		d1, b := bits.Sub64(rem[1], groupOrderL[1], b)
		d2, b := bits.Sub64(rem[2], groupOrderL[2], b)
		d3, b := bits.Sub64(rem[3], groupOrderL[3], b)

		// If borrow == 0 (rem >= L), keep diff; else keep rem.
		keepDiff := b - 1 // all-ones when b==0, 0 when b==1
		rem[0] ^= keepDiff & (rem[0] ^ d0)
		rem[1] ^= keepDiff & (rem[1] ^ d1)
		rem[2] ^= keepDiff & (rem[2] ^ d2)
		rem[3] ^= keepDiff & (rem[3] ^ d3)
	}
	return rem
}

func scalarFromWideBytes(b [64]byte) [4]uint64 {
	var x [8]uint64
	for i := 0; i < 8; i++ {
		x[i] = binary.LittleEndian.Uint64(b[i*8 : (i+1)*8])
	}
	return reduce512ModL(x)
}

func scalarFromBytes(b [32]byte) [4]uint64 {
	var x [8]uint64
	for i := 0; i < 4; i++ {
		x[i] = binary.LittleEndian.Uint64(b[i*8 : (i+1)*8])
	}
	return reduce512ModL(x)
}

func scalarToBytes(s [4]uint64) [32]byte {
	var out [32]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(out[i*8:(i+1)*8], s[i])
	}
	return out
}

// scalarMulAddModL computes (a*b + c) mod L in constant time for canonical
// scalars a, b, c < L. Since a*b + c < L^2 + L < 2^506 < 2^512, the unreduced
// product fits in eight uint64 limbs.
func scalarMulAddModL(a, b, c [4]uint64) [4]uint64 {
	var prod [8]uint64
	for i := 0; i < 4; i++ {
		var carry uint64
		for j := 0; j < 4; j++ {
			hi, lo := bits.Mul64(a[i], b[j])
			lo, c1 := bits.Add64(prod[i+j], lo, 0)
			lo, c2 := bits.Add64(lo, carry, 0)
			prod[i+j] = lo
			carry = hi + c1 + c2
		}
		prod[i+4] += carry
	}
	var addCarry uint64
	for i := 0; i < 4; i++ {
		prod[i], addCarry = bits.Add64(prod[i], c[i], addCarry)
	}
	for i := 4; i < 8; i++ {
		prod[i], addCarry = bits.Add64(prod[i], 0, addCarry)
	}
	return reduce512ModL(prod)
}

func deriveExpandedPublicKey(scalar [32]byte) ed25519.PublicKey {
	// Reduce scalar mod L before basepoint multiplication so any 32-byte
	// scalar (including unclamped Tor/vanity scalars) produces the exact same
	// group element [scalar]B with canonical scalar input.
	sBytes := scalarToBytes(scalarFromBytes(scalar))
	encoded := encodePoint(scalarBaseMult(sBytes))
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pub, encoded[:])
	return pub
}

func signExpanded(scalar, prefix [32]byte, pub ed25519.PublicKey, msg []byte) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 public key length")
	}

	h1 := sha512.New()
	h1.Write(prefix[:])
	h1.Write(msg)
	var rDigest [64]byte
	h1.Sum(rDigest[:0])
	r := scalarFromWideBytes(rDigest)
	rEncoded := encodePoint(scalarBaseMult(scalarToBytes(r)))

	h2 := sha512.New()
	h2.Write(rEncoded[:])
	h2.Write(pub)
	h2.Write(msg)
	var kDigest [64]byte
	h2.Sum(kDigest[:0])
	k := scalarFromWideBytes(kDigest)

	s := scalarFromBytes(scalar)
	sigS := scalarToBytes(scalarMulAddModL(k, s, r))

	sig := make([]byte, ed25519.SignatureSize)
	copy(sig[:32], rEncoded[:])
	copy(sig[32:], sigS[:])

	if !ed25519.Verify(pub, msg, sig) {
		return nil, errors.New("internal error: generated Ed25519 signature failed self-verification")
	}
	return sig, nil
}
