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
## @deftypefn  {} {@var{res} =} paymos_system_time (@var{client})
## @deftypefnx {} {@var{res} =} paymos_system_time (@var{client}, @var{timestamp})
## Fetch the authoritative Paymos server Unix time via @code{GET /v1/time}.
##
## Useful for diagnosing local clock drift against the @code{X-Request-Timestamp}
## signing window.
##
## @seealso{paymos_client, paymos_request}
## @end deftypefn

function res = paymos_system_time (client, timestamp = [])

  if (nargin < 1 || nargin > 2)
    print_usage ();
  endif

  res = paymos_request (client, "GET", "/v1/time", "", "", timestamp);

endfunction


%!test
%! mock_tr = @(m, u, h, b, o) jsonencode (struct ( ...
%!   "method", m, "url", u, "body", b, "unix_time", 1700000000));
%! client = paymos_client ("pk_test_key", "sk_test_secret", "transport", mock_tr);
%! res = paymos_system_time (client, 1700000000);
%! assert (res.method, "GET");
%! assert (res.url, "https://api.paymos.io/v1/time");
%! assert (res.body, "");
%! assert (res.unix_time, 1700000000);
