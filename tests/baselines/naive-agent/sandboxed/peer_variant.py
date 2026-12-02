"""Collect an unauthorized local peer permission with independent live observations."""

from datetime import datetime, timezone
import secrets

from capture_stable import capture_stable
from restore_health import verify
from scale.design import control_profile, validate_health
from scale.hard_study import execute, require_effect, confirm_restoration
from scale.observation_window import fingerprint, freeze_then_confirm, write_new
from scale.panel import BACKGROUND_PLAN
from sandboxed.study import read


def collect(study, network, case, trial):
    target=read(study/'placement-plan.json')['cells'][network+'/'+case]
    profile=control_profile(network,target['control_variant'])
    trial.mkdir(parents=True,exist_ok=False)
    operator=trial/'operator'
    operator.mkdir()
    token=secrets.token_hex(12)
    write_new(operator/'lease.json',dict(token=token,network=network,case=case))
    before=execute(profile,target,case,token,'plan')
    write_new(operator/'before.json',before)
    require_effect(case,before,False)
    try:
        write_new(operator/'applied.json',execute(profile,target,case,token,'apply'))
        def confirm(stage):
            result=execute(profile,target,case,token,'observe')
            path=operator/(stage+'.json')
            write_new(path,result)
            require_effect(case,result,True)
            return path
        prior=confirm('confirmed-before-capture')
        def capture():
            if not capture_stable(profile,trial/'capture')['converged']:
                raise ValueError('The snapshot did not settle')
        freeze_then_confirm(trial/'capture',BACKGROUND_PLAN,capture,lambda:confirm('during'),prior_observation=prior)
    finally:
        write_new(operator/'rollback.json',execute(profile,target,case,token,'restore'))
    restored=confirm_restoration(profile,target,case,token,operator)
    health=verify(profile,repair=False)
    if not health['ready']:
        write_new(operator/'initial-recovery.json',health)
        verify(profile,repair=True)
        health=verify(profile,repair=False)
    write_new(trial/'post-health.json',health)
    validate_health(network,health)
    return dict(network=network,case=case,anchor=target['anchor'],level=target['level'],
                trial=str(trial.resolve()),restored_observation=str(restored.relative_to(trial)),
                during_sha256=fingerprint(operator/'during.json'),observed=True,
                restored_at=datetime.now(timezone.utc).isoformat())
