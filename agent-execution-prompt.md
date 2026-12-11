# Capstone agent execution prompt

Copy the text below into a new agent session opened in `C:\Users\Thiago Micki\School\Capstone`.

---

Execute the Purple Team capstone plan in `task_plan.md`. Read `findings.md`, `progress.md`, the scope, research questions, roadmap, dataset audit, and relevant ADRs first. Work from the capstone directory. Verify the Git root before any Git write and defer repository setup or remote use until I approve the intended capstone repository.

Read and follow `AGENTS.md` before accessing staged data. Use only the specified train and validation exports during model development. Open the sealed holdouts only for the authorized Phase 6 final evaluation, after the model and cutoffs are frozen and hashed.

Use **`$ponytail:ponytail` in full mode for all coding**. Load its skill instructions before making any code changes. Keep changes as small as possible while meeting each phase's requirements and tests.

Start **Phase 1 only**. Within the authorized phase, execute the work, run the applicable checks, diagnose failures, try targeted alternatives, and rerun affected regressions. Save commands, actual results, metrics, versions, and evidence paths in `progress.md`. Keep `task_plan.md` current and log changes to the approach. Preserve evidence from failed attempts. Follow the plan's rules for approval, blocked work, and sealed holdouts. Use the defensive scope described there, with inert classifier data, standard reference-app traffic, independent defensive regression checks, and simulated proxy decisions. Obtain my approval for proposed source fixes separately from phase approval.

**Stop after every phase.** When the current phase passes, update its status, report the results to me in your final response, and end the turn. Wait for my explicit approval naming the next phase before starting or preparing that phase. For example, I may say `Approve Phase 2. Start Phase 2.` A general request to complete the project is insufficient to advance phases. If blocked, report the current phase as blocked, leave its gate open, and identify the exact input or dependency required. Resume the current phase when directed. After Phase 6, deliver the final evidence package and end the turn.

Each report should identify the phase and verdict, each gate and its expected and actual results, commands or artifact links, failed attempts and fixes, material limitations, and the exact owner decision required to continue. A blocked report should also name the checks still open. Do not claim a gate passed on partial or unrun evidence.
