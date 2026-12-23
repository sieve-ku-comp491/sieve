# Running Sieve on AWS

The team shares one Sieve on AWS, so scans, triage and reviews don't depend on anyone's laptop. It is the same Docker Compose stack as on a laptop, on one EC2 instance, with a login in front of it. `deploy/aws.yaml` is a CloudFormation template that creates everything below, and deleting its stack removes everything again.

| What | Where |
|---|---|
| Region | Frankfurt, `eu-central-1` |
| Instance | `m7g.xlarge`: 4 Arm vCPUs and 16 GB, because the worker runs two analyzers at a time with 2 CPUs and 4 GB each. Ubuntu 24.04 with Docker's own packages, since Sieve needs Docker Engine 26 or later. |
| Storage | 60 GB, gp3, encrypted. It holds the images, the checkouts, the SARIF files and the database. |
| Address | `https://<name>.cloudfront.net`, the `Url` output of the stack |
| Login | an Amazon Cognito user pool, to which only we add people. Each has an account with their own scans, reports, repositories, analyzers and API keys (docs/database.md, Accounts). |
| Database | PostgreSQL in the Compose stack, on the instance's disk |
| Secrets | AWS Systems Manager Parameter Store, under `/sieve/` |

docs/architecture.md (Deployment view, On AWS) has the diagram, and who can reach what.

## Cost

Prices in Frankfurt on 22 December 2026, in US dollars without tax:

| What | Price | 40 hours in a month | Never stopped |
|---|---|---|---|
| Instance, while it runs | 0.1955 per hour | 7.82 | 142.72 |
| Public IPv4 address, while it runs | 0.005 per hour | 0.20 | 3.65 |
| Disk, also while the instance is stopped | 0.0952 per GB and month | 5.71 | 5.71 |
| Together | | 13.73 | 152.08 |

CloudFront, Cognito, Parameter Store and the nightly stop cost nothing at our use. The LLM calls of a triage are billed to the person who scanned, by the provider whose API key they connected.

AWS also has managed databases. The smallest one for PostgreSQL (`db.t4g.micro`, 0.019 per hour) with its smallest disk (20 GB at 0.137) would cost 16.61 a month when it always runs, more than all of the above at 40 hours. The database on the instance costs nothing extra and keeps the accounts apart in the same way, so we use that one.

So stop the instance when nobody uses it. A schedule also stops it every night at 02:00 Istanbul time, which fails a scan that is running then.

## Setting it up

You need the AWS CLI with a profile that may create all of this, and the Session Manager plugin of the AWS CLI. Run the commands in the repo root:

    export AWS_PROFILE=<your profile> AWS_REGION=eu-central-1

1. Create the stack, from a commit that is on GitHub. It takes about 15 minutes, most of it for CloudFront.

        aws cloudformation deploy --stack-name sieve --template-file deploy/aws.yaml \
          --capabilities CAPABILITY_IAM --parameter-overrides \
          Commit="$(git rev-parse origin/main)" \
          ImageId="$(aws ssm get-parameter --query Parameter.Value --output text --name \
            /aws/service/canonical/ubuntu/server/24.04/stable/current/arm64/hvm/ebs-gp3/ami-id)"

2. Make the secrets. `deploy/keys.py` saves the two passwords of the database, the API token, the secret that opens people's API keys and the key of the login's cookie in Parameter Store. It prints no values, and keeps the ones that are there. It doesn't work on Windows itself, which has no `/dev/stdin`: run it in WSL there, or in AWS CloudShell.

        python3 deploy/keys.py

3. Read the address, the instance's ID and the user pool's ID, which the next commands need:

        aws cloudformation describe-stacks --stack-name sieve --query 'Stacks[0].Outputs' --output table

4. Let CloudFront in. AWS made a security group for our distribution along with the stack, and nobody else's distribution can be in it. Until the stack has its ID, nobody reaches the login.

        VPC="$(aws cloudformation describe-stack-resource --stack-name sieve \
          --logical-resource-id Vpc --query StackResourceDetail.PhysicalResourceId --output text)"
        GROUP="$(aws ec2 describe-security-groups --query 'SecurityGroups[0].GroupId' --output text \
          --filters Name=vpc-id,Values="$VPC" Name=group-name,Values=CloudFront-VPCOrigins-Service-SG)"
        aws cloudformation deploy --stack-name sieve --template-file deploy/aws.yaml \
          --capabilities CAPABILITY_IAM --parameter-overrides CloudFrontGroup="$GROUP"

5. Add each person. Cognito emails them the address and a first password, which works for 7 days.

        aws cognito-idp admin-create-user --user-pool-id <UserPoolId> --username <email> \
          --user-attributes Name=email,Value=<email> Name=email_verified,Value=true

Steps 1 and 2 can run at the same time. The instance builds the images of the plug-ins while the stack is still being created, and starts Sieve within two minutes once both steps are done. After step 4, the address shows the landing page, and after Log in the review queue. Each person connects an API key on their account page, or scans without AI verdicts.

## Stopping and starting

    aws ec2 stop-instances --instance-ids <InstanceId>
    aws ec2 start-instances --instance-ids <InstanceId>

Sieve is up within a minute of a start, at the same address and with its data. After the nightly stop, the instance stays off until someone starts it.

## Compared with a laptop

On 22 Dec 2026 the instance scanned the three apps at the commits and with the analyzers of the laptop runs of 16 Dec (docs/evaluation.md, End-to-end runs, first numbers), without triage:

| | PyGoat | WebGoat | Juice Shop |
|---|---|---|---|
| Scan on the laptop, an M1 MacBook | 1 min 26 s | 6 min 52 s | 2 min 56 s |
| Scan on the instance | 1 min 0 s | 2 min 6 s | 1 min 54 s |
| Findings on the laptop | 293 | 702 | 1,681 |
| Findings on the instance | 293 | 700 | 1,662 |

All the missing findings are Semgrep's. It gives a rule 5 seconds for a file, and leaves the file when three rules took longer. On the instance that happened with two large libraries, `ace.js` in WebGoat and `three.js` in Juice Shop. With 30 seconds, no rule ran out of time there, and Semgrep found 153, 498 and 72. The laptop had 153, 459 and 72, so it had left files of WebGoat early too.

### With triage and a report

On 23 Dec 2026 the three apps went through Sieve on the instance from the scan page to an exported report: scanned with every analyzer that reads their languages and triaged with gpt-6-luna, 32 items at a time. Then a person approved one finding of each, and its report was drafted, approved and exported. WebGoat and Juice Shop were scanned at their newest commits. WebGoat has three times as many findings as in the table above because ESLint was ticked this time, which reported 1,634 of them.

| | PyGoat | WebGoat | Juice Shop |
|---|---|---|---|
| Commit | `2aa4cc1` | `06a8609` | `2ce4a9b` |
| Findings | 294 | 2,384 | 1,687 |
| Items to triage, after grouping | 259 | 1,716 | 1,427 |
| Scan | 1 min 5 s | 2 min 29 s | 1 min 31 s |
| Triage | 2 min 23 s | 11 min 46 s | 10 min 8 s |
| Items with a verdict | 259 | 1,711 | 1,424 |
| True positive | 182 | 122 | 78 |
| False positive | 42 | 1,358 | 1,196 |
| Unsure | 35 | 231 | 150 |
| Cost | US$0.25 | US$2.00 | US$1.73 |
| Draft of the report | 4 s | 8 s | 9 s |

On the laptop, scan and triage took 4 min 41 s, 12 min 29 s and 16 min 18 s together (docs/evaluation.md, End-to-end runs, first numbers), but with deepseek-flash and at the pinned commits. PyGoat's triage took two runs here: OpenAI blocked a harmless request and the first run ended, which #178 has fixed since. A blocked request in WebGoat's triage was answered when it was sent again. Each draft of a report cost less than US$0.001.

## Looking inside

    aws ssm start-session --target <InstanceId>

This opens a shell without SSH or an open port. In it:

- `sudo tail -f /var/log/cloud-init-output.log` follows the first boot.
- `sudo journalctl -u sieve` says why Sieve hasn't started, such as a secret that is missing.
- `sudo docker ps` and `sudo docker logs sieve-worker-1` show the services.
- `sudo AWS_DEFAULT_REGION=eu-central-1 /opt/sieve/deploy/install.sh` builds an image again that the first boot couldn't build.

## Changing something

- Another commit of Sieve, in a shell on the instance:

        cd /opt/sieve && sudo git fetch && sudo git checkout <commit>
        sudo AWS_DEFAULT_REGION=eu-central-1 deploy/install.sh

- A setting that `docker-compose.yml` or `deploy/docker-compose.aws.yml` takes from the environment, such as `SIEVE_PLUGIN_UPLOADS`: save it as `/sieve/SIEVE_PLUGIN_UPLOADS` in Parameter Store, and run `sudo systemctl restart sieve` on the instance. Any other setting, such as `SIEVE_TRIAGE_WORKERS`, has to be added to the second file first.
- Someone who leaves: `aws cognito-idp admin-delete-user --user-pool-id <UserPoolId> --username <email>`. A login that they still have open ends after 12 hours at most. Their scans stay in the database.

A new `ImageId` or `LoginPrefix` replaces the instance or the login page when the stack is deployed again, and a new instance starts with an empty database. So keep the same values.

## Upgrading an older instance

When the template, the secrets or the accounts have changed since the commit that the instance runs:

1. Update the stack with the commands of step 4 of Setting it up. They keep the other values, and so the instance. Without `CloudFrontGroup`, a stack from before that step would shut everyone out.
2. Run `python3 deploy/keys.py` again. It makes the secrets that are new, and keeps the others.
3. When no scan is running, change to the new commit on the instance, as above.

An instance from before there were accounts (docs/database.md, Accounts) needs two more steps. Its scans stay, but nobody sees them until the last one, so agree first on who gets them.

4. Find the ID that the person has at the login, their `sub`:

        aws cognito-idp admin-get-user --user-pool-id <UserPoolId> --username <email> \
          --query "UserAttributes[?Name=='sub'].Value" --output text

5. Give them everything from before, in a shell on the instance. It prints how many rows of each table that was. What they have of the same already, such as a plug-in with the same name, stays as it is.

        sudo AWS_DEFAULT_REGION=eu-central-1 python3 /opt/sieve/deploy/start.py \
          run --rm migrate python -m app.store adopt <sub> --email <email>

The two LLM API keys that older versions kept in Parameter Store, `/sieve/DEEPSEEK_API_KEY` and `/sieve/OPENAI_API_KEY`, aren't read any more and can be deleted.

## Deleting it

This deletes the instance with its database, the login and the address:

    aws cloudformation delete-stack --stack-name sieve
    aws ssm delete-parameters --names /sieve/POSTGRES_PASSWORD /sieve/SIEVE_APP_PASSWORD \
      /sieve/SIEVE_API_TOKEN /sieve/SIEVE_KEYS_SECRET /sieve/LOGIN_COOKIE_SECRET
