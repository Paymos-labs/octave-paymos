## Copyright (C) 2026 Paymos Labs <alex@paymos.io>
##
## This file is part of the Paymos GNU Octave package.
##
## This program is free software: you can redistribute it and/or modify
## it under the terms of the GNU General Public License as published by
## the Free Software Foundation, either version 3 of the License, or
## (at your option) any later version.
##
## This program is distributed in the hope that it will be useful,
## but WITHOUT ANY WARRANTY; without even the implied warranty of
## MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
## GNU General Public License for more details.
##
## You should have received a copy of the GNU General Public License
## along with this program.  If not, see <https://www.gnu.org/licenses/>.

## -*- texinfo -*-
## @deftypefn {} {@var{digest} =} paymos_sha256 (@var{data})
## Compute the RFC 6234 SHA-256 digest of @var{data} in pure GNU Octave.
##
## @var{data} may be a character vector or a @code{uint8} byte vector.
## Returns a 1-by-32 @code{uint8} row vector.
##
## Note: All 32-bit additions use explicit modulo-@math{2^{32}} arithmetic
## via @code{double} because GNU Octave @code{uint32} addition saturates
## instead of wrapping.
## @end deftypefn

function digest = paymos_sha256 (data)

  if (nargin ~= 1)
    error ("paymos_sha256: expected exactly 1 input argument");
  endif

  if (ischar (data))
    if (~ isempty (data) && ~ isrow (data))
      error ("paymos_sha256: character input must be empty or a single row");
    endif
    if (isempty (data))
      bytes = zeros (1, 0, "uint8");
    else
      bytes = reshape (uint8 (data), 1, []);
    endif
  elseif (isa (data, "uint8"))
    if (isempty (data))
      bytes = zeros (1, 0, "uint8");
    elseif (~ isvector (data))
      error ("paymos_sha256: uint8 input must be a vector");
    else
      bytes = reshape (data, 1, []);
    endif
  else
    error ("paymos_sha256: input must be a character vector or uint8 vector");
  endif

  persistent K;
  if (isempty (K))
    K = uint32 ([ ...
      1116352408, 1899447441, 3049323471, 3921009573, ...
      961987163, 1508970993, 2453635748, 2870763221, ...
      3624381080, 310598401, 607225278, 1426881987, ...
      1925078388, 2162078206, 2614888103, 3248222580, ...
      3835390401, 4022224774, 264347078, 604807628, ...
      770255983, 1249150122, 1555081692, 1996064986, ...
      2554220882, 2821834349, 2952996808, 3210313671, ...
      3336571891, 3584528711, 113926993, 338241895, ...
      666307205, 773529912, 1294757372, 1396182291, ...
      1695183700, 1986661051, 2177026350, 2456956037, ...
      2730485921, 2820302411, 3259730800, 3345764771, ...
      3516065817, 3600352804, 4094571909, 275423344, ...
      430227734, 506948616, 659060556, 883997877, ...
      958139571, 1322822218, 1537002063, 1747873779, ...
      1955562222, 2024104815, 2227730452, 2361852424, ...
      2428436474, 2756734187, 3204031479, 3329325298]);
  endif

  H = uint32 ([ ...
    1779033703, 3144134277, 1013904242, 2773480762, ...
    1359893119, 2600822924, 528734635, 1541459225]);

  n = numel (bytes);
  pad_zeros = mod (55 - mod (n, 64), 64);
  bit_len = double (n) * 8;
  hi_word = floor (bit_len / 4294967296);
  lo_word = mod (bit_len, 4294967296);

  len_bytes = uint8 ([ ...
    mod(floor(hi_word / 16777216), 256), ...
    mod(floor(hi_word / 65536), 256), ...
    mod(floor(hi_word / 256), 256), ...
    mod(hi_word, 256), ...
    mod(floor(lo_word / 16777216), 256), ...
    mod(floor(lo_word / 65536), 256), ...
    mod(floor(lo_word / 256), 256), ...
    mod(lo_word, 256)]);

  padded = [bytes, uint8(128), zeros(1, pad_zeros, "uint8"), len_bytes];
  num_blocks = numel (padded) / 64;
  mask32 = uint32 (4294967295);

  w = zeros (1, 64, "uint32");

  for blk = 0:(num_blocks - 1)
    offset = blk * 64;
    for t = 1:16
      idx = offset + (t - 1) * 4 + 1;
      w(t) = uint32 ( ...
        double (padded(idx)) * 16777216 + ...
        double (padded(idx + 1)) * 65536 + ...
        double (padded(idx + 2)) * 256 + ...
        double (padded(idx + 3)));
    endfor

    for t = 17:64
      x = w(t - 15);
      s0 = bitxor ( ...
        bitxor ( ...
          bitor (bitshift (x, -7), bitshift (x, 25)), ...
          bitor (bitshift (x, -18), bitshift (x, 14))), ...
        bitshift (x, -3));

      y = w(t - 2);
      s1 = bitxor ( ...
        bitxor ( ...
          bitor (bitshift (y, -17), bitshift (y, 15)), ...
          bitor (bitshift (y, -19), bitshift (y, 13))), ...
        bitshift (y, -10));

      w(t) = uint32 (mod ( ...
        double (w(t - 16)) + double (s0) + double (w(t - 7)) + double (s1), ...
        4294967296));
    endfor

    a = H(1);
    b = H(2);
    c = H(3);
    d = H(4);
    e = H(5);
    f = H(6);
    g = H(7);
    h = H(8);

    for t = 1:64
      S1 = bitxor ( ...
        bitxor ( ...
          bitor (bitshift (e, -6), bitshift (e, 26)), ...
          bitor (bitshift (e, -11), bitshift (e, 21))), ...
        bitor (bitshift (e, -25), bitshift (e, 7)));

      ch = bitxor (bitand (e, f), bitand (bitxor (e, mask32), g));

      temp1 = uint32 (mod ( ...
        double (h) + double (S1) + double (ch) + double (K(t)) + double (w(t)), ...
        4294967296));

      S0 = bitxor ( ...
        bitxor ( ...
          bitor (bitshift (a, -2), bitshift (a, 30)), ...
          bitor (bitshift (a, -13), bitshift (a, 19))), ...
        bitor (bitshift (a, -22), bitshift (a, 10)));

      maj = bitxor (bitxor (bitand (a, b), bitand (a, c)), bitand (b, c));

      temp2 = uint32 (mod (double (S0) + double (maj), 4294967296));

      h = g;
      g = f;
      f = e;
      e = uint32 (mod (double (d) + double (temp1), 4294967296));
      d = c;
      c = b;
      b = a;
      a = uint32 (mod (double (temp1) + double (temp2), 4294967296));
    endfor

    H(1) = uint32 (mod (double (H(1)) + double (a), 4294967296));
    H(2) = uint32 (mod (double (H(2)) + double (b), 4294967296));
    H(3) = uint32 (mod (double (H(3)) + double (c), 4294967296));
    H(4) = uint32 (mod (double (H(4)) + double (d), 4294967296));
    H(5) = uint32 (mod (double (H(5)) + double (e), 4294967296));
    H(6) = uint32 (mod (double (H(6)) + double (f), 4294967296));
    H(7) = uint32 (mod (double (H(7)) + double (g), 4294967296));
    H(8) = uint32 (mod (double (H(8)) + double (h), 4294967296));
  endfor

  digest = zeros (1, 32, "uint8");
  for i = 1:8
    v = double (H(i));
    o = (i - 1) * 4 + 1;
    digest(o)     = uint8 (mod (floor (v / 16777216), 256));
    digest(o + 1) = uint8 (mod (floor (v / 65536), 256));
    digest(o + 2) = uint8 (mod (floor (v / 256), 256));
    digest(o + 3) = uint8 (mod (v, 256));
  endfor

endfunction
