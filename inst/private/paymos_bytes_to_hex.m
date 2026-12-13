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
## @deftypefn {} {@var{hex} =} paymos_bytes_to_hex (@var{bytes})
## Convert a @code{uint8} byte vector into a lowercase hexadecimal string.
## @end deftypefn

function hex = paymos_bytes_to_hex (bytes)

  if (nargin ~= 1)
    error ("paymos_bytes_to_hex: expected exactly 1 input argument");
  endif

  if (~ isa (bytes, "uint8"))
    error ("paymos_bytes_to_hex: input must be a uint8 vector");
  endif

  if (isempty (bytes))
    hex = "";
    return;
  endif

  hex = sprintf ("%02x", double (reshape (bytes, 1, [])));

endfunction
