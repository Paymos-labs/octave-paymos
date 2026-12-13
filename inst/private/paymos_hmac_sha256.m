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
## @deftypefn {} {@var{mac} =} paymos_hmac_sha256 (@var{key}, @var{msg})
## Compute the RFC 2104 HMAC-SHA256 authentication code in pure GNU Octave.
##
## Both @var{key} and @var{msg} may be character vectors or @code{uint8}
## byte vectors.  Returns a 1-by-32 @code{uint8} row vector.
## @end deftypefn

function mac = paymos_hmac_sha256 (key, msg)

  if (nargin ~= 2)
    error ("paymos_hmac_sha256: expected exactly 2 input arguments");
  endif

  key_bytes = to_uint8_row (key, "key");
  msg_bytes = to_uint8_row (msg, "msg");

  if (numel (key_bytes) > 64)
    key_bytes = paymos_sha256 (key_bytes);
  endif

  key_block = zeros (1, 64, "uint8");
  if (~ isempty (key_bytes))
    key_block(1:numel (key_bytes)) = key_bytes;
  endif

  ipad = bitxor (key_block, uint8 (54));
  opad = bitxor (key_block, uint8 (92));

  inner = paymos_sha256 ([ipad, msg_bytes]);
  mac = paymos_sha256 ([opad, inner]);

endfunction

function out = to_uint8_row (val, name)
  if (ischar (val))
    if (~ isempty (val) && ~ isrow (val))
      error ("paymos_hmac_sha256: %s must be empty or a single-row string", name);
    endif
    if (isempty (val))
      out = zeros (1, 0, "uint8");
    else
      out = reshape (uint8 (val), 1, []);
    endif
  elseif (isa (val, "uint8"))
    if (isempty (val))
      out = zeros (1, 0, "uint8");
    elseif (~ isvector (val))
      error ("paymos_hmac_sha256: %s uint8 input must be a vector", name);
    else
      out = reshape (val, 1, []);
    endif
  else
    error ("paymos_hmac_sha256: %s must be a character vector or uint8 vector", name);
  endif
endfunction
