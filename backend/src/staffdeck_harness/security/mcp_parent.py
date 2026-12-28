"""Deployment-owned permission to use an MCP connection via a pinned SOP tool."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from staffdeck_harness.contracts.security import ResourceRef, SecurityContext

Identifier = Annotated[str, Field(min_length=1, pattern=r"^\S+$")]
Digest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]


class ParentTool(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    tool_id: Identifier
    name: Identifier
    digest: Digest | None = None  # Only the operator's input may omit this.


class McpParentPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    tenant_id: Identifier
    agent_id: Identifier
    user_id: Identifier
    server_id: Identifier
    server_name: Identifier
    sop_id: Identifier
    steps: dict[Identifier, ParentTool] = Field(min_length=1)

    @classmethod
    def load(cls) -> McpParentPolicy | None:
        path = os.environ.get("STAFFDECK_MCP_PARENT_POLICY")
        if not path:
            return None
        try:
            policy = cls.model_validate_json(Path(path).read_bytes())
            if all(rule.digest for rule in policy.steps.values()):
                return policy
        except (OSError, ValidationError):
            pass
        logging.getLogger(__name__).warning("Invalid MCP parent policy. No extra grants enabled.")
        return None

    def allows(self, ctx: SecurityContext, parent: ResourceRef) -> bool:
        # The host supplies the frozen step binding. The catalog independently
        # resolves the live relationship and checks for personal OAuth state.
        scope = ctx.attributes.get("mcp_sop_use")
        child = parent.attributes.get("mcp_sop_child")
        if not isinstance(scope, dict) or not isinstance(child, dict):
            return False
        step = scope.get("step_id")
        rule = self.steps.get(step) if isinstance(step, str) else None
        tools = scope.get("tools")
        return (
            rule is not None
            and rule.digest is not None
            and isinstance(tools, dict)
            and tools.get(rule.tool_id) == rule.digest
            and ctx.principal_type == "user"
            and ctx.tenant_role == "member"
            and ctx.channel == "web"
            and ctx.actor_user_id in (None, self.user_id)
            and ctx.agent_id in (None, self.agent_id)
            and ctx.tenant_id == parent.tenant_id == self.tenant_id
            and ctx.principal_id == child.get("user_id") == self.user_id
            and scope.get("agent_id") == child.get("agent_id") == self.agent_id
            and scope.get("sop_id") == self.sop_id
            and parent.type == "mcp_server"
            and parent.id == self.server_id
            and parent.attributes.get("binding_status") is None
            and parent.attributes.get("enabled") is True
            and child.get("server_name") == self.server_name
            and child.get("tool_id") == rule.tool_id
            and child.get("name") == rule.name
        )
