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
## @deftypefn {} {@var{networks} =} paymos_networks ()
## Return the 13 mainnet deposit networks supported by Paymos (11 of which also
## support merchant withdrawals; @code{NEAR} and @code{SUI} are deposit-only).
##
## Returns a 1-by-13 struct array with fields @code{code}, @code{name},
## @code{deposits_enabled}, @code{withdrawals_enabled}, and
## @code{deposit_only}.
##
## @seealso{paymos_assets, paymos_fiat_currencies}
## @end deftypefn

function networks = paymos_networks ()

  if (nargin ~= 0)
    print_usage ();
  endif

  networks = struct ( ...
    "code", { ...
      "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", ...
      "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA" ...
    }, ...
    "name", { ...
      "Tron", "Ethereum", "BNB Smart Chain", "Polygon", "Arbitrum", ...
      "Optimism", "Base", "TON", "Avalanche", "Solana", "NEAR", "Sui", ...
      "Plasma" ...
    }, ...
    "deposits_enabled", { ...
      true, true, true, true, true, true, ...
      true, true, true, true, true, true, true ...
    }, ...
    "withdrawals_enabled", { ...
      true, true, true, true, true, true, ...
      true, true, true, true, false, false, true ...
    }, ...
    "deposit_only", { ...
      false, false, false, false, false, false, ...
      false, false, false, false, true, true, false ...
    });

endfunction


%!test
%! nets = paymos_networks ();
%! assert (numel (nets), 13);
%! assert (sum ([nets.deposits_enabled]), 13);
%! assert (sum ([nets.withdrawals_enabled]), 11);
%! dep_only = {nets([nets.deposit_only]).code};
%! assert (dep_only, {"NEAR", "SUI"});
%! withdraw_disabled = {nets(~ [nets.withdrawals_enabled]).code};
%! assert (withdraw_disabled, {"NEAR", "SUI"});
%! assert (numel (unique ({nets.code})), 13);
