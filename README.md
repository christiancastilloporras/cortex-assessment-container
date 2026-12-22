# Cortex XDR Assessment

Run the Cortex XDR assessment web app in an Alpine-based Docker container.
Python runs inside the container; you do not need to install Python or Python
packages on your computer.

## Requirements

- Docker Desktop, or Docker Engine with Docker Compose
- Network access from the Docker host/container to your Cortex XDR tenant API
- A web browser

## Dependencies and image build

The app's HTTP client dependencies are pinned in `requirements.txt` and
installed during the Docker image build. It uses urllib3 for pooled HTTPS
connections and orjson for API request/response JSON. The Dockerfile also
installs Alpine's `ca-certificates` package so Python can verify the Cortex XDR
HTTPS API. The first image build needs network access to pull
`python:3.12-alpine`, download the Alpine package, and install the pinned Python
packages.

## 1. Start the container

Open a terminal in the root of this folder (the directory containing
`compose.yaml`). Choose either a local build or the prebuilt Docker Hub image.

### Build from source

```sh
docker compose up --build
```

The first run builds the image and may take a few minutes. Keep this terminal
open to see application logs. Open <http://localhost:8765> in your browser; the
container does not open a browser automatically.

To run it in the background instead:

```sh
docker compose up --build -d
docker compose logs -f
```

Stop the container with Ctrl+C in the foreground, or run:

```sh
docker compose down
```

### Use the prebuilt image

The prebuilt image is published as
[`ccastilloporras/cortex-assessment-container:latest`](https://hub.docker.com/r/ccastilloporras/cortex-assessment-container).
To run it with Docker Compose, use the additional
[`compose.prebuilt.yaml`](./compose.prebuilt.yaml) file:

```sh
docker compose -f compose.prebuilt.yaml up -d
docker compose -f compose.prebuilt.yaml logs -f
```

Compose pulls the latest image when starting. Stop it with:

```sh
docker compose -f compose.prebuilt.yaml down
```

Alternatively, run the prebuilt image directly with Docker:

```sh
docker run --pull=always --detach \
  --name cortex-assessment \
  --publish 8765:8765 \
  --volume assessment-data:/data \
  --volume assessment-reports:/app/out \
  --restart unless-stopped \
  ccastilloporras/cortex-assessment-container:latest
```

Follow its logs with `docker logs -f cortex-assessment`; stop it with
`docker stop cortex-assessment`. Both run methods persist credentials and
reports in Docker volumes.

## 2. Prepare Cortex XDR API credentials

Create or obtain an API key in the Cortex XDR console under **Settings →
Configurations → Integrations → API Keys**. Use an **Advanced** key and a role
with only the read permissions required for the assessment. If the tenant
restricts source IP addresses, allow the Docker host's outbound public IP.

Have these values ready:

- **Tenant URL / FQDN**: the complete tenant API URL, including `https://`
- **API Key ID**: the key's ID, not the key itself
- **API Key**: paste the complete Advanced key
- **Customer name**: the name to show in the reports

Keep the key private. After a successful connection test, the app saves the
credentials in the Docker `assessment-data` volume so they can be reused. They
are not stored in this source folder.

## 3. Generate an assessment

1. Enter the tenant URL, API Key ID, API key, and customer name on the web page.
2. Select **Generar assessment**.
3. The app tests the API connection, then displays live progress while it
   collects data and generates the reports. Leave the browser tab open until
   generation finishes.
4. The app archives the assessment and opens the report repository, with the
   corporate report displayed in the page.

The default collection profile allows up to 10,000 records per collection.
Choose the 1,000-record profile for a faster, explicitly limited sample;
incidents and alerts are sorted newest-first where supported. You can also
select **Reutilizar datos validados** to reuse a successful collection for the
same tenant and profile for up to 24 hours. Otherwise, the app fetches fresh
data. The report shows its collection cap, cache timestamp when reused, and
container build revision.

If the connection test fails, check that the URL includes `https://`, the Key
ID and full key are correct, the key has the necessary read permissions, and
the Docker host can reach the tenant API.

The API client requests gzip responses and decompresses them when returned;
transient transport/rate-limit failures use bounded retries. Cortex XDR limits
tenants to 10 API requests per second across integrations. Incident collection
requests larger pages when supported and adjusts to the actual returned count.
Alert results are limited to 100 per request, so collecting the configured
10,000-alert sample can require up to 100 sequential requests; this page-size
limit cannot be increased through the API. Alert calls use a longer read
timeout. Each successful page is stored incrementally in the local report
volume, allowing a failed assessment to resume without rewriting the entire
collected alert set after every page. Resume checkpoints expire after 24 hours
and are removed after a fresh successful report.

Assessment progress is written both to the browser console and to the
container's stdout. API logs include the endpoint, attempt, HTTP status,
duration, and response size. They never include credentials or full response
bodies; error logs include only short, allowlisted Cortex error fields.
Paginated calls show their offsets, batch number, returned record count, and
cumulative progress. Collection phases and checkpoint saves include elapsed
times. Non-200 API responses include sanitized Cortex error fields when
present. XQL discovery distinguishes an empty result from a failed/forbidden
probe; unverified sources are flagged for manual review instead of being
reported as absent.
If the browser stream disconnects, the assessment continues and its diagnostics
remain available in `docker compose logs -f`.

## 4. View the reports

The standard single-tenant workflow generates:

- **Reporte corporativo**: an executive report with maturity score, coverage,
  incidents, alerts, findings, and recommendations.
- **Healthcheck 81 controles**: the interactive checklist, prefilled for
  checks that can be assessed from API data; other controls may need manual
  review.

Each completed assessment is saved as its own entry in the in-app report
repository, labeled with the customer and generation time. Select either report
from any saved assessment to load it in the viewer without leaving the app.
Open <http://localhost:8765/reports> any time to browse the repository.

Archived reports are stored in the Docker `assessment-reports` volume and
persist across container restarts. Fleet comparison is not part of this
single-tenant container workflow.

## Network and credential security

Compose publishes port 8765 on **all host network interfaces**. Other devices
that can reach this computer may be able to open the app at
`http://<host-ip>:8765`. The web app has no user authentication, so run it only
on a trusted network and restrict access with your firewall. Do not expose it
directly to the public internet.

The API key is saved in the persistent Docker `assessment-data` volume after a
successful connection test. Archived reports may contain sensitive tenant
information and remain in the `assessment-reports` volume. Running
`docker compose down` keeps both volumes. To remove saved credentials and all
archived reports as well as the containers, run:

```sh
docker compose down --volumes
```

Use a dedicated least-privilege API key and rotate it when appropriate.

## Publish the Docker image

The GitHub Actions workflow runs only when manually started from the
repository's **Actions** tab. It builds the `Dockerfile` and publishes both a
full commit SHA tag (for example,
`your-dockerhub-user/cortex-assessment-container:<commit-sha>`) and the moving
`latest` tag.

To enable publishing, create a GitHub Environment named `dockerhub` under
**Settings → Environments**. Add the following environment secrets there:

- `DOCKERHUB_USERNAME`: your Docker Hub username
- `DOCKERHUB_TOKEN`: the Docker Hub access token (not your account password)

The publishing job is scoped to the `dockerhub` environment and reads
credentials only from its environment secrets. This keeps them limited to the
publishing job; you can also configure environment protection rules, such as
required reviewers, under **Settings → Environments**. Do not put credentials
in the workflow file or repository. Create the `cortex-assessment-container`
repository in your Docker Hub account before the first run.

## Troubleshooting

- **The page does not load:** check `docker compose ps`, confirm Docker is
  running, and allow inbound port 8765 through the host firewall for the
  intended network.
- **Port 8765 is already in use:** stop the other service, or change the host
  side of the `ports` entry in `compose.yaml` (for example, `"8766:8765"`) and
  open <http://localhost:8766>.
- **The tenant connection fails:** verify the tenant URL, Key ID, complete API
  key, API role permissions, outbound network access, and any tenant IP
  allowlist.
- **Assessment fails while collecting incidents or other API data:** the
  progress console and container logs show the API path, pagination range,
  attempt number, request duration, and underlying network error. Transient
  errors are retried up to three times; persistent failures include the final
  cause to help diagnose tenant or network connectivity.
- **A report is unavailable:** wait for generation to finish and check the
  progress output in the browser or `docker compose logs`.

## Repository contents

This folder is the complete, minimal container project. It includes the
container configuration, instructions, Python modules required by the app, and
the healthcheck HTML template. It intentionally excludes local credentials,
generated reports, PDFs, and unrelated development utilities.

The `.gitignore` helps prevent accidental commits of local secrets and data,
but it cannot remove files already tracked by Git. Review `git status` before
pushing; if a credential was committed, rotate it and remove it from repository
history.
