# Running Sieve on AWS

The team shares one Sieve on AWS, so scans, triage and reviews don't depend on anyone's laptop. It is the same Docker Compose stack as on a laptop, on one EC2 instance, with a login in front of it. `deploy/aws.yaml` is a CloudFormation template that creates everything below, and deleting its stack removes everything again.

| What | Where |
|---|---|
| Region | Frankfurt, `eu-central-1` |
| Instance | `m7g.xlarge`: 4 Arm vCPUs and 16 GB, because the worker runs two analyzers at a time with 2 CPUs and 4 GB each. Ubuntu 24.04 with Docker's own packages, since Sieve needs Docker Engine 26 or later. |
| Storage | 60 GB, gp3, encrypted. It holds the images, the checkouts, the SARIF files and the database. |
| Address | `https://<name>.cloudfront.net`, the `Url` output of the stack |
| Login | an Amazon Cognito user pool, to which only we add people |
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

CloudFront, Cognito, Parameter Store and the nightly stop cost nothing at our use. The LLM calls of a triage cost the same as on a laptop, and go to the accounts of the two API keys.

So stop the instance when nobody uses it. A schedule also stops it every night at 02:00 Istanbul time, which fails a scan that is running then.

## Setting it up

You need the AWS CLI with a profile that may create all of this, the Session Manager plugin of the AWS CLI, and an `.env` with the two LLM API keys. Run the commands in the repo root:

    export AWS_PROFILE=<your profile> AWS_REGION=eu-central-1

1. Create the stack, from a commit that is on GitHub. It takes about 15 minutes, most of it for CloudFront.

        aws cloudformation deploy --stack-name sieve --template-file deploy/aws.yaml \
          --capabilities CAPABILITY_IAM --parameter-overrides \
          Commit="$(git rev-parse origin/main)" \
          ImageId="$(aws ssm get-parameter --query Parameter.Value --output text --name \
            /aws/service/canonical/ubuntu/server/24.04/stable/current/arm64/hvm/ebs-gp3/ami-id)"

2. Save the secrets. `deploy/keys.py` copies the two API keys from `.env` into Parameter Store, and makes the database password, the API token and the key of the login's cookie. It prints no values.

        python3 deploy/keys.py

3. Read the address, the instance's ID and the user pool's ID, which the next commands need:

        aws cloudformation describe-stacks --stack-name sieve --query 'Stacks[0].Outputs' --output table

4. Add each person. Cognito emails them the address and a first password, which works for 7 days.

        aws cognito-idp admin-create-user --user-pool-id <UserPoolId> --username <email> \
          --user-attributes Name=email,Value=<email> Name=email_verified,Value=true

Steps 1 and 2 can run at the same time. The instance builds the images of the plug-ins while the stack is still being created, and starts Sieve within two minutes once both steps are done. Then the address asks for the login and shows the review queue.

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

## Looking inside

    aws ssm start-session --target <InstanceId>

This opens a shell without SSH or an open port. In it:

- `sudo tail -f /var/log/cloud-init-output.log` follows the first boot.
- `sudo journalctl -u sieve` says why Sieve hasn't started, such as a secret that is missing.
- `sudo docker ps` and `sudo docker logs sieve-worker-1` show the services.

If CloudFront or the login ever fails, the web app can still be reached at http://localhost:8080 with a tunnel through the same service:

    aws ssm start-session --target <InstanceId> --document-name AWS-StartPortForwardingSession \
      --parameters portNumber=8080,localPortNumber=8080

## Changing something

- Another commit of Sieve, in a shell on the instance:

        cd /opt/sieve && sudo git fetch && sudo git checkout <commit>
        sudo AWS_DEFAULT_REGION=eu-central-1 deploy/install.sh

- A new API key: change it in `.env`, run `deploy/keys.py` again, and run `sudo systemctl restart sieve` on the instance.
- A setting of docker-compose.yml, such as `SIEVE_TRIAGE_MODELS`: save it as `/sieve/SIEVE_TRIAGE_MODELS` in Parameter Store and restart `sieve` in the same way.
- Someone who leaves: `aws cognito-idp admin-delete-user --user-pool-id <UserPoolId> --username <email>`. A login that they still have open ends after 12 hours at most.

A new `ImageId` or `LoginPrefix` replaces the instance or the login page when the stack is deployed again, and a new instance starts with an empty database. So keep the same values.

## Deleting it

This deletes the instance with its database, the login and the address:

    aws cloudformation delete-stack --stack-name sieve
    aws ssm delete-parameters --names /sieve/DEEPSEEK_API_KEY /sieve/OPENAI_API_KEY \
      /sieve/POSTGRES_PASSWORD /sieve/SIEVE_API_TOKEN /sieve/LOGIN_COOKIE_SECRET
