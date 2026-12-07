"""同族影响面（Phase 3）：特征提取 → 共享物索引 → 传播查询 → 留一评测。

模块边界：
- ``features`` 只读固件解包产物，产出单台特征 JSON；
- ``index`` 把特征汇成共享物反查表；
- ``rules`` 是等级口径的唯一来源；
- ``query`` 产出带共享物与出处的候选；
- ``eval`` 做留一验证与基线对比。
"""

from __future__ import annotations

__all__ = ["features", "index", "query", "rules", "eval"]
