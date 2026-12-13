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
## @deftypefn  {} {@var{data} =} paymos_request (@var{client}, @var{method}, @var{path})
## @deftypefnx {} {@var{data} =} paymos_request (@var{client}, @var{method}, @var{path}, @var{query})
## @deftypefnx {} {@var{data} =} paymos_request (@var{client}, @var{method}, @var{path}, @var{query}, @var{body})
## @deftypefnx {} {@var{data} =} paymos_request (@var{client}, @var{method}, @var{path}, @var{query}, @var{body}, @var{timestamp})
## Execute a signed HTTPS JSON request against the Paymos Merchant API.
##
## Constructs canonical HMAC-SHA256 headers (@code{Authorization} and
## @code{X-Request-Timestamp}) along with @code{User-Agent: paymos-octave/1.0.0},
## @code{Content-Type: application/json}, and @code{Accept: application/json},
## sends the request with strict TLS certificate verification and zero redirect
## following, and decodes the JSON response via @code{jsondecode}.
##
## Under GNU Octave, all live HTTP methods are executed through a hardened
## synchronous @code{curl} subprocess (@code{popen2} with @code{sync_mode = true},
## @code{-q} first to ignore @file{.curlrc}, @code{--proto =https},
## @code{--proto-redir =https}, @code{--max-redirs 0}, @code{--tlsv1.2}, stdin
## @code{--config -}, and atomic @code{0600} @code{mkstemp} payload files) so
## redirects are disabled and @code{certificate_filename} is strictly honored.
## Non-Octave environments use @code{weboptions}/@code{webread}/@code{webwrite},
## and tests may supply an injectable @code{client.transport} function handle.
##
## @var{query} may be empty (@code{""} or @code{[]}), a pre-encoded query string
## starting with @code{?}, or a scalar struct encoded according to Paymos RFC 3986
## canonical sorting rules.  @var{body} may be empty, a raw JSON string, or a
## struct encoded with @code{jsonencode}.
##
## @seealso{paymos_client, paymos_sign_request, paymos_system_time}
## @end deftypefn

function data = paymos_request (client, method, path, query = "", body = [], timestamp = [])

  if (nargin < 3 || nargin > 6)
    print_usage ();
  endif

  if (~ isstruct (client) || ~ isscalar (client))
    error ("paymos_request: client must be a scalar struct created by paymos_client");
  endif
  if (~ isfield (client, "api_key") || ~ isfield (client, "api_secret") || ...
      ~ isfield (client, "base_url") || ~ isfield (client, "timeout"))
    error ("paymos_request: client struct is missing required fields");
  endif

  ## Re-validate client configuration so mutated structs cannot downgrade HTTPS or TLS
  cert_file = "default";
  if (isfield (client, "certificate_filename"))
    cert_file = client.certificate_filename;
  endif
  transport = [];
  if (isfield (client, "transport"))
    transport = client.transport;
  endif
  validated = paymos_client (client.api_key, client.api_secret, ...
                             "base_url", client.base_url, ...
                             "timeout", client.timeout, ...
                             "certificate_filename", cert_file, ...
                             "transport", transport);

  if (isstruct (query))
    query_str = paymos_build_query (query);
  elseif (isnumeric (query) && isempty (query))
    query_str = "";
  elseif (ischar (query))
    query_str = query;
  else
    error ("paymos_request: query must be a struct, query string, or empty");
  endif

  if (isnumeric (body) && isempty (body))
    body_json = "";
  elseif (ischar (body))
    if (~ isempty (body) && ~ isrow (body))
      error ("paymos_request: JSON body string must be empty or single-row");
    endif
    body_json = body;
  elseif (isstruct (body))
    body_json = jsonencode (body);
  else
    error ("paymos_request: body must be a struct, JSON string, or empty");
  endif

  sig = paymos_sign_request (validated.api_key, validated.api_secret, ...
                             method, path, query_str, body_json, timestamp);

  method_up = toupper (method);
  full_url = [validated.base_url, path, query_str];

  header_fields = { ...
    "Authorization", sig.authorization; ...
    "X-Request-Timestamp", sig.timestamp; ...
    "Content-Type", "application/json"; ...
    "Accept", "application/json" ...
  };

  user_agent = validated.user_agent;
  if (isfield (client, "user_agent") && ischar (client.user_agent) && ...
      ~ isempty (client.user_agent) && isrow (client.user_agent))
    ub = double (uint8 (client.user_agent));
    if (all (ub >= 32 & ub <= 126))
      user_agent = client.user_agent;
    endif
  endif

  if (isa (validated.transport, "function_handle"))
    opts = build_weboptions (method_up, user_agent, validated.timeout, ...
                             header_fields, validated.certificate_filename);
    raw_resp = validated.transport (method_up, full_url, header_fields, body_json, opts);
  elseif (exist ("OCTAVE_VERSION", "builtin") ~= 0)
    ## Under GNU Octave, route ALL methods through hardened curl (never webread/webwrite,
    ## because Octave's url-transfer.cc hardcodes CURLOPT_FOLLOWLOCATION=true and ignores
    ## CertificateFilename, and Octave's webwrite rejects JSON payloads).
    raw_resp = send_curl_request (method_up, full_url, header_fields, ...
                                  body_json, user_agent, ...
                                  validated.certificate_filename, validated.timeout);
  else
    opts = build_weboptions (method_up, user_agent, validated.timeout, ...
                             header_fields, validated.certificate_filename);
    if (strcmp (method_up, "GET"))
      raw_resp = webread (full_url, opts);
    else
      raw_resp = webwrite (full_url, body_json, opts);
    endif
  endif

  if (isstruct (raw_resp))
    data = raw_resp;
  elseif (ischar (raw_resp))
    if (isempty (strtrim (raw_resp)))
      data = struct ();
    else
      data = jsondecode (raw_resp);
    endif
  else
    error ("paymos_request: unexpected response type from HTTP transport");
  endif

endfunction

function opts = build_weboptions (method_up, user_agent, timeout, header_fields, cert_file)
  method_lo = tolower (method_up);
  nv = { ...
    "UserAgent", user_agent, ...
    "Timeout", timeout, ...
    "ContentType", "text", ...
    "MediaType", "application/json", ...
    "HeaderFields", header_fields, ...
    "CertificateFilename", cert_file ...
  };
  if (any (strcmp (method_lo, {"get", "post", "put", "delete", "patch"})))
    nv{end + 1} = "RequestMethod";
    nv{end + 1} = method_lo;
  endif
  opts = weboptions (nv{:});
endfunction

function raw_resp = send_curl_request (method_up, full_url, header_fields, ...
                                       body_json, user_agent, cert_file, timeout)
  timeout_str = sprintf ("%.0f", ceil (timeout));
  args = { ...
    "-q", ...
    "--silent", "--show-error", "--fail", ...
    "--proto", "=https", "--proto-redir", "=https", ...
    "--max-redirs", "0", "--tlsv1.2", ...
    "--max-time", timeout_str, ...
    "--config", "-" ...
  };

  cfg_lines = { ...
    sprintf('url = "%s"', curl_escape(full_url)), ...
    sprintf('request = "%s"', curl_escape(method_up)), ...
    sprintf('user-agent = "%s"', curl_escape(user_agent)) ...
  };

  for i = 1:rows (header_fields)
    hdr_line = [header_fields{i, 1}, ": ", header_fields{i, 2}];
    cfg_lines{end + 1} = sprintf ('header = "%s"', curl_escape (hdr_line));
  endfor

  if (~ strcmp (cert_file, "default"))
    cfg_lines{end + 1} = sprintf ('cacert = "%s"', curl_escape (cert_file));
  endif

  body_fid = -1;
  tmp_body = "";
  in_fd = -1;
  out_fd = -1;
  pid = -1;
  reaped = false;

  unwind_protect
    if (~ isempty (body_json))
      [body_fid, tmp_body, mk_msg] = mkstemp (fullfile (tempdir (), "paymos_req_XXXXXX"));
      if (body_fid < 0)
        error ("paymos_request: failed to create temporary JSON request file: %s", mk_msg);
      endif
      payload_bytes = uint8 (body_json);
      written = fwrite (body_fid, payload_bytes, "uint8");
      if (written ~= numel (payload_bytes))
        error ("paymos_request: failed to write temporary JSON request file");
      endif
      fclose (body_fid);
      body_fid = -1;
      cfg_lines{end + 1} = sprintf ('data-binary = "@%s"', curl_escape (tmp_body));
    elseif (~ strcmp (method_up, "GET") && ~ strcmp (method_up, "HEAD"))
      cfg_lines{end + 1} = 'header = "Content-Length: 0"';
    endif

    [in_fd, out_fd, pid] = popen2 ("curl", args, true);
    if (pid < 0)
      error ("paymos_request: failed to start curl subprocess for HTTPS %s request", method_up);
    endif

    cfg_text = [strjoin(cfg_lines, "\n"), "\n"];
    fputs (in_fd, cfg_text);
    fclose (in_fd);
    in_fd = -1;

    chunks = {};
    while (~ feof (out_fd))
      chunk = fread (out_fd, 65536, "*char")';
      if (~ isempty (chunk))
        chunks{end + 1} = chunk;
      elseif (~ isempty (ferror (out_fd)))
        error ("paymos_request: error reading response stream from curl");
      endif
    endwhile
    fclose (out_fd);
    out_fd = -1;

    [reaped_pid, status, wp_msg] = waitpid (pid);
    if (reaped_pid > 0)
      reaped = true;
    else
      error ("paymos_request: failed to reap curl process: %s", wp_msg);
    endif

    if (WIFEXITED (status))
      exit_code = WEXITSTATUS (status);
      if (exit_code ~= 0)
        error ("paymos_request: HTTPS %s request failed (curl exit code %d)", ...
               method_up, exit_code);
      endif
    elseif (WIFSIGNALED (status))
      error ("paymos_request: HTTPS %s request terminated by signal %d", ...
             method_up, WTERMSIG (status));
    else
      error ("paymos_request: HTTPS %s request ended abnormally (status %d)", ...
             method_up, status);
    endif

    if (isempty (chunks))
      raw_resp = "";
    else
      raw_resp = [chunks{:}];
    endif
  unwind_protect_cleanup
    if (body_fid >= 0)
      try
        fclose (body_fid);
      catch
      end_try_catch
    endif
    if (in_fd >= 0)
      try
        fclose (in_fd);
      catch
      end_try_catch
    endif
    if (out_fd >= 0)
      try
        fclose (out_fd);
      catch
      end_try_catch
    endif
    if (pid > 0 && ~ reaped)
      try
        waitpid (pid);
      catch
      end_try_catch
    endif
    if (~ isempty (tmp_body) && exist (tmp_body, "file") == 2)
      try
        unlink (tmp_body);
      catch
      end_try_catch
    endif
  end_unwind_protect
endfunction

function out = curl_escape (s)
  b = double (uint8 (s));
  if (any (b < 32 | b == 127))
    error ("paymos_request: control characters are not allowed in curl configuration");
  endif
  out = strrep (s, '\', '\\');
  out = strrep (out, '"', '\"');
endfunction


%!test
%! mock_tr = @(m, u, h, b, o) jsonencode (struct ( ...
%!   "method", m, "url", u, "body", b, ...
%!   "auth", h{1, 2}, "ts", h{2, 2}, ...
%!   "ct", h{3, 2}, "accept", h{4, 2}, ...
%!   "ua", o.UserAgent, "cert", o.CertificateFilename));
%! client = paymos_client ("pk_test_key", "sk_test_secret", "transport", mock_tr);
%! res = paymos_request (client, "POST", "/v1/invoices", "", ...
%!                       struct ("amount", "10.00"), 1700000000);
%! assert (res.method, "POST");
%! assert (res.url, "https://api.paymos.io/v1/invoices");
%! assert (res.body, '{"amount":"10.00"}');
%! assert (res.auth, "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
%! assert (res.ts, "1700000000");
%! assert (res.ct, "application/json");
%! assert (res.accept, "application/json");
%! assert (res.ua, "paymos-octave/1.0.0");
%! assert (res.cert, "default");

%!test
%! ## Verify struct query encoding + RFC 3986 sorting + -0.0 normalization + HEAD method
%! mock_tr = @(m, u, h, b, o) jsonencode (struct ("method", m, "url", u, "auth", h{1, 2}, "body", b));
%! client = paymos_client ("pk_test_key", "sk_test_secret", "transport", mock_tr);
%! params = struct ("project_id", "prj/a", "limit", 50);
%! params.status = {"paid_over", "paid"};
%! res = paymos_request (client, "GET", "/v1/invoices", params, "", 1700000000);
%! assert (res.url, ...
%!         "https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over");
%! assert (res.auth, "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
%! assert (res.body, "");
%! res_zero = paymos_request (client, "GET", "/v1/invoices", struct ("offset", -0.0), "", 1700000000);
%! assert (res_zero.url, "https://api.paymos.io/v1/invoices?offset=0");
%! res_head = paymos_request (client, "HEAD", "/v1/time", "", "", 1700000000);
%! assert (res_head.method, "HEAD");

%!error <https://> paymos_request (struct ("api_key", "pk_test_1", "api_secret", "sk_test_1", "base_url", "http://api.paymos.io", "timeout", 30), "GET", "/v1/time")
