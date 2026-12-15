"""LangGraph 状态图 - Planner-Executor-Reflector 循环。

本文件只保留图的组装（入口/边/条件跳转）与节点方法的 mixin 声明；
节点实现见 nodes/planner.py、nodes/executor.py、nodes/reflector.py、nodes/skills.py，
模块级工具函数与提示词支撑见 graph_support.py。
"""

import asyncio
import functools
import json
import os
import re
from collections import deque
from typing import Literal, Optional, Any, Dict, List, Callable, Set, Tuple, Iterator
from urllib.parse import urlparse

from langgraph.graph import StateGraph, END
from langgraph.checkpoint.memory import InMemorySaver
from langchain_core.language_models import BaseChatModel
import structlog

from .context import DeepAgentState, STEExperience, PlannerContext, ReflectorContext, ExecutorContext
from . import surface_facts
from . import chain as chain_lib
from . import baseline_probes
from . import param_hunt
from .guard import AntiAddictionGuard
from .mcp.executors.meta_executor import MetaToolExecutor
from .memory import ContextCompressor
from .agents import AgentOrchestrator

logger = structlog.get_logger(__name__)

from .graph_support import *  # noqa: F401,F403
from .nodes.planner import PlannerMixin
from .nodes.executor import ExecutorMixin
from .nodes.reflector import ReflectorMixin
from .nodes.skills import SkillsMixin


class DeepAgentGraph(PlannerMixin, ExecutorMixin, ReflectorMixin, SkillsMixin):
    """Deep Agent 状态图（节点实现分散在 nodes/* mixin 中）"""

    def __init__(
            self,
            llm: BaseChatModel,
            tools: Dict[str, Any],
            max_iterations: int = 50,
            ste_callback: Optional[Callable] = None,
            knowledge_router=None,
    ):
        self.llm = llm
        self.tools = tools
        self.max_iterations = max_iterations
        self.ste_callback = ste_callback  # async callable: (STEExperience) -> None
        self.knowledge_router = knowledge_router

        self.meta_executor = MetaToolExecutor(tools)
        self.guard = AntiAddictionGuard()

        # ── 多 Agent 编排器（形态 D）：独立裁决（verifier）/报告（reporter）角色，
        #    由 reflector/summarizer 节点调用；meta_executor 供复现协议复用 ──
        self.orchestrator = AgentOrchestrator(llm=llm, meta_executor=self.meta_executor)

        # 双路由一致性校验：代码映射 vs SKILL.md 导航索引（lru_cache 保证进程内只跑一次）
        _validate_skill_index_consistency()

        # 会话内已执行任务指纹（工具+参数精确匹配）：执行前硬去重，
        # 同质任务连代码生成/执行都跳过，节省轮次与 LLM token
        self._exec_fingerprints: deque = deque(maxlen=40)
        # 参数矩阵（P0-2）：跨轮去重集合 + 最近一次登录成功的 session 名
        self._hunt_tried: set = set()
        self._auth_session: str = ""
        # 登录后"服务器自己送去的那一页"：认证态补测绘与命中后枚举都打这一页，
        # 不再写死某个 CMS 的后台路径（2026-11-29 通用化）
        self._auth_landing: str = ""
        # 知识检索缓存：同一方向只查一次（_fetch_knowledge_payloads）
        self._kb_cache: Dict[str, str] = {}
        # skill 手册文件内容缓存（secknowledge 静态 read）
        self._skill_cache: Dict[str, str] = {}
        # 块级加载器缓存：filename → 原始正文 / 解析后的块列表
        self._skill_raw_cache: Dict[str, str] = {}
        self._skill_block_cache: Dict[str, List[Tuple[str, str]]] = {}
        # 本轮注入的 skill 块 (块id, 签名)：供命中率度量与前端透出
        self._last_skill_blocks: List[Tuple[str, str]] = []
        # 证据原文库去重：已入 vault 的证据指纹（前 60 字符），实例级跨轮去重
        self._evidence_seen: Set[str] = set()
        self._evidence_id: int = 0
        # 源码情报去重（_extract_source_intel）：类名集合指纹，防同份源码跨轮重复入资产面板
        self._source_intel_seen: Set[str] = set()
        # 用户实时纠偏/补充指令（steer）：运行中由 chat_server 追加，Planner 每轮消费
        # （不打断任务，只影响后续轮次的方向与任务生成）
        self.steering: List[str] = []
        # 当前 run 的会话 id：pause 节点要靠它找到"正在等的是哪个会话"（S5）
        self.session_id: str = ""
        self._steering_consumed: int = 0
        self.compressor = ContextCompressor(llm)

        self.graph = self._build_graph()
        self.memory = InMemorySaver()
        self.app = self.graph.compile(checkpointer=self.memory)

    def _build_graph(self) -> StateGraph:
        workflow = StateGraph(DeepAgentState)

        workflow.add_node("planner", self._planner_node)
        workflow.add_node("executors", self._executor_node)
        workflow.add_node("reflector", self._reflector_node)
        workflow.add_node("compressor", self._compressor_node)
        # S5：卡点提问不结束 run，由 pause 节点原地等回答，回答后回到 planner
        workflow.add_node("pause", self._pause_node)
        workflow.add_node("summarizer", self._summarizer_node)

        workflow.set_entry_point("planner")
        workflow.add_edge("planner", "executors")
        workflow.add_edge("executors", "reflector")
        workflow.add_conditional_edges(
            "reflector",
            self._should_continue,
            {"continue": "planner", "compress": "compressor", "summarize": "summarizer",
             "end": END, "pause": "pause"}
        )
        workflow.add_conditional_edges(
            "pause",
            self._after_pause,
            {"resume": "planner", "timeout": "summarizer"},
        )
        workflow.add_edge("compressor", "planner")
        workflow.add_edge("summarizer", END)

        return workflow

    async def run(self, goal: str, thread_id: str = "default") -> Dict[str, Any]:
        # PER 循环每轮消耗 3 步（planner/executor/reflector），LangGraph 默认 recursion_limit=25
        # 只够约 8 轮，max_iterations 较大时必须显式放大，否则抛 GRAPH_RECURSION_LIMIT 错误
        config = {
            "configurable": {"thread_id": thread_id},
            "recursion_limit": max(40, self.max_iterations * 3 + 15),
        }
        initial_state = DeepAgentState(
            current_goal=goal,
            session_id=str(getattr(self, "session_id", "") or ""),
            messages=[{"role": "user", "content": goal}],
        )

        final_state = None
        async for event in self.app.astream(initial_state, config):
            for node_name, state in event.items():
                logger.debug("node_completed", node=node_name)
                final_state = state

        return final_state
