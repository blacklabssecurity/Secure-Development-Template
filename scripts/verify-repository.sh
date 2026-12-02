#!/usr/bin/env bash

security_error() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

security_usage() {
    printf 'Usage: %s --repo OWNER/REPO [--owner LOGIN]' "${0##*/}"
    if [[ $mode == initialize ]]; then
        printf ' [--dry-run | --apply]\n'
        printf 'Defaults to a read-only plan. Apply requires the authorized owner session.\n'
    else
        printf '\nVerifies the repository with read-only GitHub API calls.\n'
    fi
    printf 'Requires gh and jq. Organization repositories require an explicitly authorized --owner.\n'
}

# REST references: docs.github.com/rest/repos/repos (security settings),
# /rest/actions/permissions, /rest/repos/rules, and /rest/checks/runs.
# Keep gh diagnostics (including debug HTTP traffic) out of script output.
security_api() {
    GH_DEBUG= GH_PROMPT_DISABLED=1 gh api --hostname github.com \
        -H 'Accept: application/vnd.github+json' \
        -H 'X-GitHub-Api-Version: 2022-11-28' "$@" 2>/dev/null
}

security_read() {
    local endpoint=$1
    shift
    security_api --method GET "$endpoint" "$@" ||
        security_error "GET $endpoint failed or is unsupported. Check access and repository capabilities."
}

security_json() {
    jq -e "$@" >/dev/null || security_error 'Invalid or unexpected JSON in policy or GitHub response.'
}

security_verify_owner() {
    local actor authorized repo_owner repo_owner_type login
    repo_state=$(security_read "$endpoint")
    security_json --arg target "$target" '
        (.full_name | ascii_downcase) == ($target | ascii_downcase)
        and .permissions.admin == true and .archived == false and .disabled == false
        and (.default_branch | type == "string" and length > 0)
        and (.id | type == "number" and . > 0)
        and (.owner.id | type == "number" and . > 0)
        and (.owner.login | type == "string" and length > 0)
    ' <<<"$repo_state"
    repository_id=$(jq -r .id <<<"$repo_state")
    default_branch=$(jq -r .default_branch <<<"$repo_state")
    repo_owner=$(jq -r .owner.login <<<"$repo_state")
    repo_owner_type=$(jq -r .owner.type <<<"$repo_state")
    case $repo_owner_type in
        User)
            authorized=${requested_owner:-$repo_owner}
            [[ ${authorized,,} == "${repo_owner,,}" ]] ||
                security_error 'The specified owner differs from the verified repository owner.'
            ;;
        Organization)
            authorized=$requested_owner
            [[ -n $authorized ]] || security_error 'An explicitly authorized --owner is required for an organization repository.'
            ;;
        *) security_error 'Unrecognized repository owner type.' ;;
    esac
    actor=$(security_read 'user')
    login=$(jq -r .login <<<"$actor")
    [[ ${login,,} == "${authorized,,}" && ${login,,} != blacklabssecurity-dev ]] ||
        security_error 'Authenticate as the authorized individual owner using a separate owner session.'
    authorized=$(security_read "users/$authorized")
    security_json --argjson actor "$actor" '
        .type == "User" and .id == $actor.id and (.id | type == "number" and . > 0 and floor == .)
        and (.login | ascii_downcase) == ($actor.login | ascii_downcase)
    ' <<<"$authorized"
    owner_id=$(jq -r .id <<<"$authorized")
    if [[ $repo_owner_type == User ]]; then
        [[ $owner_id == "$(jq -r .owner.id <<<"$repo_state")" ]] ||
            security_error 'The authenticated user ID differs from the repository owner ID.'
    fi
}

security_load_policy() {
    local config="$root/config/repository-security.json" token
    security_json '
        .schema_version == 1
        and [.rulesets[].path] == ["rulesets/protect-main-branch.json", "rulesets/owner-only-merge.json"]
        and .documented_policy.actions.default_workflow_permissions == "read"
        and .documented_policy.actions.can_approve_pull_request_reviews == false
        and .documented_policy.private_vulnerability_reporting == true
        and (.documented_policy.enable_where_supported | sort) ==
            ["dependabot_alerts", "dependency_analysis", "secret_scanning", "secret_scanning_push_protection"]
        and (.verified_repository_files.baseline_workflow.required_check | type == "string" and length > 0)
        and (.deployment.owner_actor_resolution.token | type == "string" and length > 0)
    ' "$config"
    check_name=$(jq -r .verified_repository_files.baseline_workflow.required_check "$config")
    token=$(jq -r .deployment.owner_actor_resolution.token "$config")
    primary=$(jq -ce . "$root/rulesets/protect-main-branch.json")
    secondary=$(jq -ce . "$root/rulesets/owner-only-merge.json")
    security_json --arg check "$check_name" '
        .name == "Protect-Main-Branch" and .target == "branch" and .enforcement == "active"
        and .conditions == {ref_name:{include:["~DEFAULT_BRANCH"],exclude:[]}}
        and .bypass_actors == []
        and ([.rules[].type] | sort) == ["deletion","non_fast_forward","pull_request","required_status_checks"]
        and any(.rules[]; .type == "pull_request"
            and .parameters.required_review_thread_resolution == true
            and .parameters.allowed_merge_methods == ["squash"])
        and any(.rules[]; .type == "required_status_checks"
            and .parameters.strict_required_status_checks_policy == true
            and .parameters.do_not_enforce_on_create == false
            and (.parameters.required_status_checks |
                length == 1 and .[0].context == $check
                and (.[0].integration_id | type == "number" and . > 0 and floor == .)))
    ' <<<"$primary"
    check_app_id=$(jq -r '.rules[] | select(.type == "required_status_checks") |
        .parameters.required_status_checks[0].integration_id' <<<"$primary")
    security_json --arg token "$token" '
        .name == "Owner-Only-Merge" and .target == "branch" and .enforcement == "active"
        and .conditions == {ref_name:{include:["~DEFAULT_BRANCH"],exclude:[]}}
        and .rules == [{type:"update"}]
        and .bypass_actors == [{actor_id:$token,actor_type:"User",bypass_mode:"always"}]
    ' <<<"$secondary"
    secondary=$(jq -c --argjson id "$owner_id" '.bypass_actors[0].actor_id = $id' <<<"$secondary")
}

security_ruleset() {
    local desired=$1 key=$2 name id detail count
    name=$(jq -r .name <<<"$desired")
    count=$(jq --arg name "$name" '[.[] | select((.name | ascii_downcase) == ($name | ascii_downcase))] | length' <<<"$rulesets")
    case $count in
        0) security_plan "$key" "Create active $name ruleset"; return ;;
        1) ;;
        *) security_error "Multiple rulesets match $name. Review with the repository owner." ;;
    esac
    id=$(jq -er --arg name "$name" --arg target "$target" '
        .[] | select((.name | ascii_downcase) == ($name | ascii_downcase))
        | select(.source_type == "Repository" and (.source | ascii_downcase) == ($target | ascii_downcase))
        | .id | select(type == "number" and . > 0 and floor == .)
    ' <<<"$rulesets") || security_error "$name matches an inherited or unreadable ruleset."
    detail=$(security_read "$endpoint/rulesets/$id")
    jq -e --argjson desired "$desired" '
        def normalize: .rules |= sort_by(.type)
            | .conditions.ref_name |= (.include |= sort | .exclude |= sort);
        {name,target,enforcement,conditions,rules,bypass_actors} | normalize == ($desired | normalize)
    ' <<<"$detail" >/dev/null ||
        security_error "$name differs from the approved policy or its bypass list is unreadable. Owner review required."
    printf 'Verified %s.\n' "$name"
}

security_check_baseline() {
    local ref commit checks
    ref=$(jq -rn --arg branch "$default_branch" '$branch | @uri')
    commit=$(security_read "$endpoint/branches/$ref")
    commit=$(jq -er '.commit.sha | select(type == "string" and test("^[0-9a-f]{40}$"))' <<<"$commit") ||
        security_error 'Unable to verify the default-branch commit.'
    checks=$(security_read "$endpoint/commits/$commit/check-runs?filter=latest&per_page=100" --paginate)
    jq -se --arg check "$check_name" --argjson app "$check_app_id" '
        any(.[].check_runs[]; .name == $check and .app.id == $app
            and .status == "completed" and .conclusion == "success")
    ' <<<"$checks" >/dev/null ||
        security_error 'Required baseline check did not succeed on the default-branch tip with the approved GitHub App.'
    printf 'Verified successful source-bound baseline check on the default branch.\n'
}

security_plan() {
    pending+=("$1")
    printf 'Pending: %s.\n' "$2"
}

security_inspect() {
    local actions reporting alerts status feature
    pending=()
    actions=$(security_read "$endpoint/actions/permissions")
    jq -e '.enabled == true' <<<"$actions" >/dev/null ||
        security_error 'GitHub Actions is disabled or unreadable. The required baseline check cannot be guaranteed.'
    actions=$(security_read "$endpoint/actions/permissions/workflow")
    security_json '
        (.default_workflow_permissions == "read" or .default_workflow_permissions == "write")
        and (.can_approve_pull_request_reviews | type == "boolean")
    ' <<<"$actions"
    if ! jq -e '.default_workflow_permissions == "read" and .can_approve_pull_request_reviews == false' <<<"$actions" >/dev/null; then
        security_plan actions 'Set read-only default workflow permissions and disallow Actions PR approvals'
    else
        printf 'Verified default workflow permissions and Actions PR approval policy.\n'
    fi

    reporting=$(security_read "$endpoint/private-vulnerability-reporting")
    security_json '.enabled | type == "boolean"' <<<"$reporting"
    if [[ $(jq -r .enabled <<<"$reporting") == false ]]; then
        security_plan reporting 'Enable private vulnerability reporting'
    else
        printf 'Verified private vulnerability reporting.\n'
    fi

    for feature in secret_scanning secret_scanning_push_protection; do
        status=$(jq -r --arg feature "$feature" '.security_and_analysis[$feature].status // "unreadable"' <<<"$repo_state")
        case $status in
            enabled) printf 'Verified %s.\n' "$feature" ;;
            disabled) security_plan "$feature" "Enable $feature" ;;
            *) printf 'Unverified or unsupported: %s. Owner review required.\n' "$feature" ;;
        esac
    done
    # A 404 can also conceal missing access or feature availability.
    if alerts=$(security_api --method GET --include "$endpoint/vulnerability-alerts") &&
        [[ $alerts =~ ^HTTP/[^[:space:]]+[[:space:]]+204([[:space:]]|$) ]]; then
        printf 'Verified Dependabot vulnerability alerts.\n'
    else
        printf 'Unverified or unsupported: Dependabot vulnerability alerts. Owner review required.\n'
    fi
    printf 'Manual verification required: dependency analysis, legacy protection, action SHA pinning, CODEOWNERS eligibility, and effective access and merge enforcement.\n'
    printf 'Source repository settings in the manifest are reference values.\n'

    rulesets=$(security_read "$endpoint/rulesets?includes_parents=true&per_page=100" --paginate)
    rulesets=$(jq -cse '
        select(length > 0 and all(.[]; type == "array" and all(.[]; (.name | type == "string"))))
        | add
    ' <<<"$rulesets") || security_error 'Invalid ruleset listing.'
    security_ruleset "$primary" primary
    security_ruleset "$secondary" secondary
}

security_apply() {
    local operation=$1 method path payload feature
    case $operation in
        actions)
            method=PUT path="$endpoint/actions/permissions/workflow"
            payload='{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}'
            ;;
        reporting)
            method=PUT path="$endpoint/private-vulnerability-reporting"
            security_api --method "$method" "$path" >/dev/null ||
                security_error "Enable request failed for $path. Inspect current state before retrying."
            return
            ;;
        secret_scanning|secret_scanning_push_protection)
            method=PATCH path=$endpoint feature=$operation
            payload=$(jq -cn --arg feature "$feature" '{security_and_analysis:{($feature):{status:"enabled"}}}')
            ;;
        primary) method=POST path="$endpoint/rulesets" payload=$primary ;;
        secondary) method=POST path="$endpoint/rulesets" payload=$secondary ;;
        *) security_error 'Unknown planned change.' ;;
    esac
    security_api --method "$method" "$path" --input - <<<"$payload" >/dev/null ||
        security_error "$method $path failed or is unsupported. Inspect current state before retrying."
}

repository_security_main() {
    set +x
    set -euo pipefail
    local mode=$1 target='' requested_owner='' apply=false flag='' operation previous='' completed=0
    local endpoint repo_state repository_id default_branch owner_id root check_name check_app_id
    local primary secondary rulesets initial_identity initial_repository_id initial_branch
    local -a pending
    shift
    while (($#)); do
        case $1 in
            --repo) [[ $# -ge 2 && -z $target ]] || security_error 'Specify one --repo OWNER/REPO.'; target=$2; shift ;;
            --owner) [[ $# -ge 2 && -z $requested_owner && -n $2 ]] || security_error 'Specify one --owner LOGIN.'; requested_owner=$2; shift ;;
            --dry-run|--apply)
                [[ $mode == initialize && -z $flag ]] || security_error 'Conflicting or unsupported execution mode.'
                flag=$1
                if [[ $1 == --apply ]]; then apply=true; fi
                ;;
            -h|--help) security_usage; return ;;
            *) security_error 'Unknown argument. See --help.' ;;
        esac
        shift
    done
    [[ $target =~ ^[a-zA-Z0-9][a-zA-Z0-9-]*/[a-zA-Z0-9_.-]+$ && ${target#*/} != . && ${target#*/} != .. ]] ||
        security_error 'An explicit GitHub.com target is required. Use --repo OWNER/REPO.'
    [[ -z $requested_owner || $requested_owner =~ ^[a-zA-Z0-9][a-zA-Z0-9-]*$ ]] ||
        security_error 'Invalid GitHub owner login.'
    command -v gh >/dev/null && command -v jq >/dev/null || security_error 'Install gh and jq.'
    root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
    endpoint="repos/$target"
    security_verify_owner
    initial_identity=$owner_id initial_repository_id=$repository_id initial_branch=$default_branch
    security_load_policy
    printf 'Target: github.com/%s (default branch %s).\n' "$target" "$default_branch"
    security_check_baseline
    while :; do
        security_inspect
        if [[ -n $previous ]]; then
            for operation in "${pending[@]}"; do
                [[ $operation != "$previous" ]] || security_error 'Read-back did not confirm the requested change.'
            done
            # Optional security fields can disappear from the API response.
            if [[ $previous == secret_scanning* ]]; then
                jq -e --arg feature "$previous" '.security_and_analysis[$feature].status == "enabled"' \
                    <<<"$repo_state" >/dev/null || security_error 'Security feature read-back is unavailable.'
            fi
            printf 'Confirmed read-back for %s.\n' "$previous"
        fi
        if (( ${#pending[@]} == 0 )); then
            printf 'Verified managed settings. See any owner-verification items above.\n'
            return
        fi
        if [[ $mode == verify ]]; then security_error 'Managed settings differ from the approved baseline.'; fi
        if [[ $apply == false ]]; then printf 'Dry run complete.\n'; return; fi
        (( completed < 6 )) || security_error 'Repository settings changed during deployment. Review before retrying.'
        previous=${pending[0]}
        if [[ $previous == primary || $previous == secondary ]]; then
            security_check_baseline
        fi
        security_apply "$previous"
        completed=$((completed + 1))
        security_verify_owner
        [[ $owner_id == "$initial_identity" && $repository_id == "$initial_repository_id" && $default_branch == "$initial_branch" ]] ||
            security_error 'Repository or owner identity changed during deployment.'
    done
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    repository_security_main verify "$@"
fi
