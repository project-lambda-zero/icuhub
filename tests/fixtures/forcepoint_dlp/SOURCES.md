# Forcepoint DLP fixture sources

Primary contract: [Forcepoint DLP 9.0 REST API Guide](https://help.forcepoint.com/dlp/90/restapi/).

- Authentication: [authentication process](https://help.forcepoint.com/dlp/90/restapi/A0AEF442-C3FC-48C2-8A21-BD82922CD645.html), [refresh token](https://help.forcepoint.com/dlp/90/restapi/A23F7B8B-D924-4489-ABD3-1A3ADB1B2792.html), and [access token](https://help.forcepoint.com/dlp/90/restapi/970FB12F-AEED-458E-8166-5B0366813409.html).
- Incidents: [Get Incidents](https://help.forcepoint.com/dlp/90/restapi/7DAC5768-4C59-492A-B7F5-AD75D349215F.html) and [Update Incidents](https://help.forcepoint.com/dlp/90/restapi/AF4558CE-7B75-4C53-AA4D-6FB7AE592C3D.html), including every request, response, and status-code descendant.
- Policies: [Get Policy APIs](https://help.forcepoint.com/dlp/90/restapi/3CE93266-7D5D-474B-872F-796CFF5718BF.html) and [Create and Update Policy APIs](https://help.forcepoint.com/dlp/90/restapi/B9942FE6-DD50-4A85-8D8D-0F847E7D9400.html), including every nested schema and example topic.

The published incident success example is malformed JSON. `incident.json` is a sanitized, valid vendor-shaped reconstruction from the documented response-field tables, not a literal copy of that example. Identifiers, host names, IP addresses, user names, policy names, and file names are synthetic. No live manager data or credentials are included.

The policy transport tests construct request and response bodies from the official field tables and valid portions of the official examples. String booleans remain strings, numeric `number_of_matches` follows the published examples, and malformed extra braces, commas, quoting, and caption whitespace are not treated as wire requirements.
