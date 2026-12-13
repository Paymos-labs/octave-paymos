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
## @deftypefn {} {@var{encoded} =} paymos_base64_encode (@var{data})
## Encode @var{data} into a single-line RFC 4648 Base64 character vector
## without embedded newlines.
## @end deftypefn

function encoded = paymos_base64_encode (data)

  if (nargin ~= 1)
    error ("paymos_base64_encode: expected exactly 1 input argument");
  endif

  if (ischar (data))
    if (~ isempty (data) && ~ isrow (data))
      error ("paymos_base64_encode: character input must be empty or a single row");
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
      error ("paymos_base64_encode: uint8 input must be a vector");
    else
      bytes = reshape (data, 1, []);
    endif
  else
    error ("paymos_base64_encode: input must be a character vector or uint8 vector");
  endif

  n = numel (bytes);
  if (n == 0)
    encoded = "";
    return;
  endif

  persistent alphabet;
  if (isempty (alphabet))
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  endif

  n_groups = ceil (n / 3);
  encoded = repmat ("=", 1, n_groups * 4);

  for g = 0:(n_groups - 1)
    i = g * 3 + 1;
    o = g * 4 + 1;

    b0 = double (bytes(i));
    has1 = (i + 1) <= n;
    has2 = (i + 2) <= n;
    b1 = 0;
    b2 = 0;
    if (has1)
      b1 = double (bytes(i + 1));
    endif
    if (has2)
      b2 = double (bytes(i + 2));
    endif

    triple = b0 * 65536 + b1 * 256 + b2;

    encoded(o)     = alphabet(floor (triple / 262144) + 1);
    encoded(o + 1) = alphabet(mod (floor (triple / 4096), 64) + 1);
    if (has1)
      encoded(o + 2) = alphabet(mod (floor (triple / 64), 64) + 1);
    endif
    if (has2)
      encoded(o + 3) = alphabet(mod (triple, 64) + 1);
    endif
  endfor

endfunction
