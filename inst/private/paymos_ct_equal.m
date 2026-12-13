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
## @deftypefn {} {@var{equal} =} paymos_ct_equal (@var{a}, @var{b})
## Constant-time byte-by-byte equality comparison on @code{uint8} vectors or
## character vectors.  Returns logical @code{true} if @var{a} and @var{b} have
## identical length and bytes, @code{false} otherwise.
## @end deftypefn

function equal = paymos_ct_equal (a, b)

  if (nargin ~= 2)
    error ("paymos_ct_equal: expected exactly 2 input arguments");
  endif

  ba = to_bytes (a);
  bb = to_bytes (b);

  if (numel (ba) ~= numel (bb))
    equal = false;
    return;
  endif

  diff_acc = uint8 (0);
  for i = 1:numel (ba)
    diff_acc = bitor (diff_acc, bitxor (ba(i), bb(i)));
  endfor

  equal = (diff_acc == uint8 (0));

endfunction

function out = to_bytes (val)
  if (isa (val, "uint8"))
    if (isempty (val))
      out = zeros (1, 0, "uint8");
    elseif (~ isvector (val))
      error ("paymos_ct_equal: uint8 input must be a vector");
    else
      out = reshape (val, 1, []);
    endif
  elseif (ischar (val))
    if (~ isempty (val) && ~ isrow (val))
      error ("paymos_ct_equal: character input must be empty or a single row");
    endif
    if (isempty (val))
      out = zeros (1, 0, "uint8");
    else
      out = reshape (uint8 (val), 1, []);
    endif
  else
    error ("paymos_ct_equal: inputs must be uint8 or character vectors");
  endif
endfunction
