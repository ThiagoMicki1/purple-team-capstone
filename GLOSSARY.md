# Purple Team: A Framework for Web Application Security

This glossary defines the people and concepts used while scoping the web application security capstone.

## People

**AI-assisted app builder**:
A person building a web application with an AI coding agent who has limited security expertise.
_Avoid_: vibe coder, nontechnical user

## Core Concepts

**Purple Team cycle**:
A coordinated process where controlled attack testing and defensive monitoring and response inform a code fix, a retest, and a recorded lesson.

**Safe test environment**:
A controlled non-production copy or deployment of the app where every selected vulnerability is tested and code fixes are verified.

**Project-owned test fixture**:
A small, intentionally vulnerable app or endpoint maintained by the project to safely reproduce a family the chosen reference app cannot demonstrate; it runs only in the isolated test environment.

**Confirmed finding**:
A specific vulnerability verified by a safe test, recorded with its attack family and affected route or input so its fix and protection state can be tracked independently.

**Production probe**:
A limited, predefined attack-like request sent to a live app only after the owner approves it; the probe stops if anything unexpected happens.

**Production protection**:
The optional deployment of the framework's gate and IDS to a live app after the user explicitly chooses to enable them; full attack tests and fix verification stay in the safe test environment, with only approved limited probes sent to production.

**Supported application profile**:
A documented web application setup that the framework is designed to support; a fixed reference app is used for repeatable evaluation.

**ML traffic detector**:
A trained model that examines incoming application requests and flags selected attack patterns; the same detector is used in gate and IDS modes.

**Bundled ML model**:
A versioned detector trained offline on selected data and packaged with the framework; it does not learn from live application traffic.

**Machine-learning gate**:
The temporary blocking mode of the production protection: it uses the ML traffic detector and a blocking mechanism to stop an individual selected request when the detector is highly confident, while a confirmed finding is being fixed.

**IDS**:
A monitoring mode of the same ML traffic detector that records and alerts on selected attack patterns after the code fix is verified; its incident-response workflow handles any blocking action.

**Incident response workflow**:
The process started by an IDS alert: high-confidence attacks in trained families can be blocked automatically; uncovered or uncertain attacks produce an evidence-backed alert and practical next steps for the app owner, who decides on further containment.

## Attack Types

**Attack family**:
A distinct class of related attacks that exploit a common kind of weakness; one family can include many different payloads or techniques.

**SQL injection (SQLi)**:
A web vulnerability where attacker-controlled input changes a database command executed by the application.

**Cross-site scripting (XSS)**:
A web vulnerability where attacker-controlled content is interpreted as executable script by a user's browser.

**Prompt injection**:
An attack on an LLM-integrated application where untrusted input manipulates the model into ignoring intended instructions or taking an unintended action.
