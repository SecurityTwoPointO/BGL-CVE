# BGL-CVE

Public dashboard for NVD publications from 1 January 2026 Eastern time. Search descriptions, CVE IDs and CWE IDs. CISA KEV is a separate indicator of known exploitation. NVD publication may lag disclosure.

## Publish

Use a new public repository on main. Under Settings → Pages choose GitHub Actions. In Actions → Update BGL-CVE choose Run workflow. Confirm the default site works before adding a custom domain. Verify ownership through GitHub account settings → Pages using the provided TXT record. Then save the hostname in repository Settings → Pages, point the subdomain CNAME at the owner's github.io host and enable Enforce HTTPS after the certificate is ready. Remove the DNS record before ever detaching the domain.

## Operations

The workflow runs every two hours at minute 17 UTC, subject to GitHub delays. It rebuilds the annual baseline every three days and overlays NVD recent and modified records on every run. The CISA catalog is downloaded each run. A failed build leaves the previous Pages deployment available. Check the public status.json for the last successful build and watch Actions failures. The report job writes one weekly deployment receipt to the repository. Monitor Actions if repository rules prevent this commit. GitHub can disable scheduled jobs after 60 days of repository inactivity.

For local testing with Python 3.12, install ijson==3.6.0 and run python build.py followed by python -m http.server 8000 --directory dist. Open http://localhost:8000. The first build downloads annual NVD feeds. Subsequent builds use the local baseline for up to four days. A full archive search loads all monthly data into the browser. Check bandwidth before promoting the site to a large audience.

[NVD feeds](https://nvd.nist.gov/vuln/data-feeds) · [CISA KEV](https://github.com/cisagov/kev-data)

This product uses data from the NVD API but is not endorsed or certified by the NVD.
