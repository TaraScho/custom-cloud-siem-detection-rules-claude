#!/usr/bin/env bash
set -euo pipefail

# .env holds AWS_PROFILE/AWS_REGION but nothing sources it into the shell except the Python
# scripts' own loader — export it here too, or identity resolution below depends on whatever
# the ambient shell happens to have. The ambient AWS_PROFILE identity is only used for the
# printed target/caller display and to retain region config; it never fires the trigger.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
if [[ -f "$REPO_ROOT/.env" ]]; then
  set -a
  source "$REPO_ROOT/.env"
  set +a
fi

SUFFIX="$(date +%s)-$RANDOM"
SECRET_NAME="test-secret-$SUFFIX"
USER_NAME="test-user-$SUFFIX"
POLICY_NAME="test-policy-$SUFFIX"

SECRET_ARN=""
ACCESS_KEY_ID=""
SECRET_ACCESS_KEY=""

setup() {
  SECRET_ARN=$(aws secretsmanager create-secret \
    --name "$SECRET_NAME" \
    --secret-string "disposable-test-value" \
    --query ARN --output text)

  aws iam create-user --user-name "$USER_NAME" >/dev/null

  cat >/tmp/${POLICY_NAME}.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "secretsmanager:GetSecretValue",
      "Resource": "$SECRET_ARN"
    }
  ]
}
EOF

  aws iam put-user-policy \
    --user-name "$USER_NAME" \
    --policy-name "$POLICY_NAME" \
    --policy-document "file:///tmp/${POLICY_NAME}.json" >/dev/null
  rm -f "/tmp/${POLICY_NAME}.json"

  KEY_JSON=$(aws iam create-access-key --user-name "$USER_NAME" --output json)
  ACCESS_KEY_ID=$(jq -r .AccessKey.AccessKeyId <<<"$KEY_JSON")
  SECRET_ACCESS_KEY=$(jq -r .AccessKey.SecretAccessKey <<<"$KEY_JSON")

  # IAM eventual consistency — give the new access key time to become usable.
  sleep 10
}

trigger() {
  local region="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region --profile "${AWS_PROFILE:-default}" 2>/dev/null)}}"
  env -u AWS_SESSION_TOKEN -u AWS_PROFILE \
    AWS_ACCESS_KEY_ID="$ACCESS_KEY_ID" \
    AWS_SECRET_ACCESS_KEY="$SECRET_ACCESS_KEY" \
    AWS_REGION="$region" \
    aws secretsmanager get-secret-value --secret-id "$SECRET_NAME" >/dev/null
}

cleanup() {
  aws iam delete-access-key --user-name "$USER_NAME" --access-key-id "$ACCESS_KEY_ID" >/dev/null 2>&1 || true
  aws iam delete-user-policy --user-name "$USER_NAME" --policy-name "$POLICY_NAME" >/dev/null 2>&1 || true
  aws iam delete-user --user-name "$USER_NAME" >/dev/null 2>&1 || true
  aws secretsmanager delete-secret --secret-id "$SECRET_NAME" --force-delete-without-recovery >/dev/null 2>&1 || true
}

IDENTITY=$(aws sts get-caller-identity --output json)
ACCOUNT=$(jq -r .Account <<<"$IDENTITY")
CALLER=$(jq -r .Arn <<<"$IDENTITY")

echo "target : $ACCOUNT"
echo "caller : $CALLER"
echo "trigger: $(declare -f trigger)"

if [[ "${1:-}" != "--confirm" ]]; then
  echo -e "\nDry run only. Review the target and action above, then re-run with --confirm."
  exit 0
fi

trap cleanup EXIT
setup
trigger
echo -e "\nfired at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
