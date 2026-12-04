# 情报来源默认值与显式输入的组成及隔离分析

> 分析对象：本仓库 `stix2/environment.py`（`ObjectFactory` / `Environment`）、`stix2/workbench.py`（工作台全局封装）、`stix2/properties.py` 与 `stix2/v21/common.py`（属性定义与清洗）、`stix2/markings/`（标记传播 API），以及 `stix2/test/v21/test_environment.py` 所固定的行为契约。
> 分析场景：两家情报机构在**同一进程**中各自生产报告（STIX SDO/SRO），要求各自的默认创建者（`created_by_ref`）与共享限制（`object_marking_refs`）互不串台，且调用方显式传入的字段具有可解释的优先级。
> 文中的行为结论除引用代码行号外，均经独立探针脚本在当前代码上实证（探针不读取任何外部不可信数据，仅导入本仓库库代码）。

---

## 1. 涉及的组件与状态存放位置

| 组件 | 位置 | 持有的状态 | 生命周期 |
| --- | --- | --- | --- |
| `ObjectFactory` | `stix2/environment.py:10-104` | `self._defaults`（默认值字典）、`self._list_append`（列表合并开关）、`self._list_properties`（固定为 `['external_references', 'object_marking_refs']`） | 实例级 |
| `Environment` | `stix2/environment.py:107-159` | `self.factory`（工厂对象引用）、`self.source`（`CompositeDataSource`）、可选 `self.sink` | 实例级 |
| Workbench 全局函数 | `stix2/workbench.py:71-89` | 模块级单例 `_environ = Environment(store=MemoryStore())`，`create`/`set_default_*` 全部绑定到该单例 | **进程级全局** |
| 属性语义 | `stix2/v21/common.py:93,105`、`stix2/properties.py:507+` | `created_by_ref` 为 `ReferenceProperty(valid_types='identity')`；`object_marking_refs` 为 `ListProperty(ReferenceProperty(valid_types='marking-definition'))` | 类级定义 |

关键事实：**默认值只存放在 `ObjectFactory._defaults` 这一处**。`Environment` 自身不复制工厂状态，仅持有工厂引用并把调用转发过去（`environment.py:141-159`）。因此"隔离"问题本质上是"工厂实例是否被共享"的问题。

---

## 2. 最终情报对象是如何组成的：默认来源 × 显式输入

### 2.1 组合流水线（`ObjectFactory.create`，`environment.py:75-104`）

```
properties = copy.deepcopy(self._defaults)        # 第 85 行：以默认值的深拷贝为基底
        │
        ├─ 若 list_append=True 且某列表属性同时存在于默认值与 kwargs：
        │     从 kwargs 弹出该属性，把显式值 extend/append 进基底列表      # 第 87-100 行
        │     （显式传 None 则从基底删除该属性；默认值非 list 先包成单元素 list）
        │
        └─ properties.update(**kwargs)             # 第 102 行：其余显式值整体覆盖
        │
        ▼
return cls(**properties)                           # 第 104 行：交给 STIX 类校验/构造
```

这条流水线给出了一条**可解释的优先级规则**：

1. **默认值是基底，不是强制项**——任何显式 kwarg 都能在同一次 `create()` 中改变结果；
2. 标量属性走最后的 `update()`，**显式值整体替换默认值**；
3. 两个列表属性在 `list_append=True`（默认）时走**合并**而非替换，是唯一的例外；
4. 显式 `None` 是一种有明确语义的输入：标量属性写入 `None` 后由 STIX 类的可选属性清洗逻辑丢弃该键；列表属性在合并分支里被直接 `del`（`environment.py:91-93`）。两种路径的最终效果都是"本次对象不携带该属性"。

### 2.2 逐属性的优先级真值表

| 属性 | 默认值来源 | 显式传入具体值 | 显式传入 `None` | 备注 |
| --- | --- | --- | --- | --- |
| `created_by_ref` | `set_default_creator` | **显式覆盖**默认 | 属性不出现（实证 #4，文档 `environment.ipynb` 同样示例） | 标量，永远是替换语义；接受 ID 字符串或 Identity 对象，由 `ReferenceProperty.clean` 归一化为 ID 字符串 |
| `created` | `set_default_created`，同时写入 `modified`（`environment.py:54-61`） | 显式覆盖 `created` | 回退到 STIX 类自动生成时间 | `created` 与 `modified` 在默认值层面耦合 |
| `modified` | 与默认 `created` 同值 | 显式 `modified` 可经 `update()` 单独覆盖，从而与 `created` 分离 | 同可选属性清洗 | 这是调用方主动偏离默认时间戳的合法口子 |
| `external_references` | `set_default_external_refs` | `list_append=True`：**合并**；`False`：**替换** | 合并模式下删除默认键（`environment.py:91-93`）；替换模式下 `update` 写入 `None` 后被清洗丢弃（实证：替换模式 `None` 同样丢属性） | 单对象默认值会被包成 `[值]` 再合并（`environment.py:94-95`） |
| `object_marking_refs` | `set_default_object_marking_refs` | 同上，受 `list_append` 控制 | 同上 | 传播限制的核心，详见第 3 节 |
| 其他一切属性（含报告的 `object_refs`、`name`、`published` 等） | 工厂不管理 | 完全由显式 kwarg 决定 | — | `_list_properties` 是硬编码白名单，工厂对名单外的列表属性（如 `object_refs`）不做任何合并 |

### 2.3 实证摘要（同进程双工厂）

- 两个各自 `new` 出来的 `ObjectFactory`，分别配置机构 A 的 Identity + TLP:RED、机构 B 的 Identity + TLP:GREEN，连续 `create()` 出的对象各自只携带本机构的 `created_by_ref` 与标记，**互不污染**（实证 #1）。
- 显式 `created_by_ref=<另一个 Identity ID>` 永远压过默认创建者（实证 #8d）；显式 `created_by_ref=None` 可产出无创建者的对象。
- 显式列表在默认 `list_append=True` 下与默认标记合并，顺序为"默认在前、显式在后"（实证 #5）。

---

## 3. 追加还是替换：`list_append` 如何改变传播限制

`object_marking_refs` 引用 marking-definition（典型如 TLP），下游消费方按 STIX 标记语义对多个标记取**最严约束的并集**。因此工厂在这个属性上的合并策略，直接决定机构级强制限制能否被单次调用稀释。

### 3.1 `list_append=True`（库默认，`environment.py:33,87-100`）

- **默认标记被保留，显式标记追加在后**。机构 A 工厂默认 TLP:RED 时，调用方即使传入 TLP:AMBER，产出对象同时带 RED 与 AMBER，下游仍按 RED 处理——**机构的强制共享下限不会被调用方放宽**，这是多机构同进程场景下最安全的默认选择。
- 显式传单个对象或列表均可：单对象走 `append`，列表走 `extend`（`environment.py:97-100`）。
- **无去重**：显式传入与默认相同的标记会产生重复引用（实证 #7，TLP:RED 出现两次）。库不负责消解，重复不改变限制语义但会污染数据整洁度，需要调用方自行避免。
- 显式 `None` 是唯一能在单次调用中**整体移除**默认标记的手段（`environment.py:91-93`，实证 #5）。也就是说，默认限制并非"不可绕过"，绕过方式是显式清空而不是传入更宽松的标记——这一点必须在机构接入规范中写明，否则调用方可能在不知情下产出无任何传播限制的报告。

### 3.2 `list_append=False`

- 显式列表经 `update()` **整体替换**默认标记（实证 #6）。调用方拿到对传播限制的完全控制权，同时也意味着**机构默认的强制 TLP 可能在每次创建时被无意丢弃**。
- 显式 `None` 同样导致属性缺失。
- 该开关是**工厂构造参数**，存于 `self._list_append`，没有对应的 setter，工厂建成后无法按调用切换（`grep` 确认 `list_append` 仅出现在 `environment.py`）。需要两种语义的机构必须维护两个工厂。

### 3.3 对外部引用的同款影响

`external_references` 走完全相同的机制。追加模式下机构默认的来源/出处引用会随每份报告强制带出；替换模式下调用方可以只保留自己的引用。它不构成传播限制，但影响情报溯源的完整性，选型时应与标记策略一并考虑。

### 3.4 标记的事后调整不走工厂

对象建成之后，标记增删由 `stix2/markings/__init__.py` 的 `add_markings` / `remove_markings` / `set_markings` / `clear_markings` 负责，它们返回**新版本对象**，与工厂默认值完全无关。工厂只管"出生时带什么"，不管"出生后怎么改"——这两层不要混淆。

---

## 4. 默认值后续调整与连续创建之间的隔离责任

### 4.1 库已经实现的隔离（可以依赖的保证）

1. **工厂实例之间状态独立。** `_defaults` 是每个 `ObjectFactory` 实例自己的字典；两家机构各自构造工厂，默认创建者与标记天然互不可见（实证 #1）。
2. **每次 `create()` 都从默认值的深拷贝出发。** `copy.deepcopy(self._defaults)`（`environment.py:85`）保证一次创建中对基底列表的 `extend/append` 不会回写工厂状态。连续创建结果稳定：第一次合并了显式标记，第二次不传时仍只得到默认标记（实证 #8b）。
3. **已创建对象是不可变快照，默认值调整不回溯。** `set_default_*` 只改 `_defaults`，影响此后的 `create()`；此前产出的 SDO 已构造完成，不会被追溯修改（实证 #9：`before` 保持旧创建者，`after` 才是新创建者）。
4. **数据源/汇按 Environment 实例独立。** 每个 `Environment` 在 `__init__` 中新建自己的 `CompositeDataSource`（`environment.py:130`），各自 `add` 的对象不会流入对方的 source/sink。
5. **标量默认值同样受深拷贝保护**，且 STIX 对象构造完成后即冻结，调用方拿到的对象无法反向改写工厂。

### 4.2 库不保证、必须由调用方承担的边界

1. **共享工厂实例 = 共享全部默认值。** `Environment` 只存工厂引用（`environment.py:129`），不做防御性复制。两个 Environment 传入同一个工厂时，对其中一个调用 `set_default_creator`，另一个的下一次 `create()` 立即看到新值（实证 #2）。多机构场景下这是最典型的串台路径。
2. **`Environment()` 的缺省工厂是 def 期求值的单例哨兵。** 签名 `factory=ObjectFactory()`（`environment.py:128`）在函数定义时构造一次，所有未显式传工厂的 Environment 共享同一对象（实证：两个默认 Environment 的 `factory is` 相同）。因此"偷懒不传工厂"会把不同业务线静默挂到同一默认状态上。
3. **Workbench 是进程级全局单例。** `workbench.py:71` 的 `_environ` 在模块导入时创建，模块级 `set_default_creator` 等函数（`workbench.py:74-77`）直接操作它；`_setup_workbench()` 还把所有 SDO 包装函数绑定到该单例（`workbench.py:162`）。在同进程服务两家机构的程序里使用 workbench 全局 API，一家机构调整默认值会影响全进程后续所有创建（实证 #3）。**多机构场景应避免使用 workbench 层。**
4. **构造期与 setter 存在可变对象别名，深拷贝只发生在 `create()` 内。** `__init__` 与四个 `set_default_*` 都是直接赋值，不复制入参（`environment.py:37-44,48-73`）。调用方若在**第一次 `create()` 之前**继续修改自己手里的列表，改动会渗入工厂默认值（实证 #8a：构造后 `marks.append(TLP_GREEN)`，首次创建即带上两个标记）。第一次 `create()` 之后再改则无影响，因为此后工厂持有的列表已与外部列表分离（深拷贝发生在每次创建时）。安全做法：传入前自行拷贝，或构造后放弃外部引用。
5. **`list_append` 无法按调用覆盖。** 它是工厂级固定策略，单次 `create()` 没有参数可以临时切换；需要两种语义就得建两个工厂。
6. **工厂不校验引用合法性、不做标记冲突消解、不保证引用完整性。** ID 是否合法、Identity 是否存在于某个数据源，都要等 `cls(**properties)` 构造或 `Environment.creator_of()` 查询时才暴露（`environment.py:171-188`，依赖数据源中能查到该 Identity）。两家机构各自的 Identity 应写入各自 Environment 的 store，跨机构引用的合法性由应用层负责。
7. **默认值的"时间点语义"需要调用方自己管理。** `set_default_created` 会同时锁定 `modified`（`environment.py:59-61`），且调整默认值只影响之后的对象；需要"某批次统一时间戳"的机构应在批次开始前设置、批次结束后重置，库没有批次/上下文概念。

### 4.3 责任划分一览

| 关注点 | 库已保证 | 调用方责任 |
| --- | --- | --- |
| 不同工厂实例间默认值互不可见 | ✅ | 必须为每家机构分别构造工厂，禁止共享 |
| 单次创建不污染工厂默认状态 | ✅（`create` 内 deepcopy） | — |
| 构造前传入的可变对象不被外部改动影响 | ❌（构造期别名） | 传前拷贝或放弃引用 |
| 默认值调整不影响已创建对象 | ✅（对象冻结 + 快照语义） | 自行在正确时机调用 setter |
| 共享工厂/默认工厂/workbench 的隔离 | ❌ | 不共享工厂、不传缺省工厂、不用 workbench 全局 API |
| 强制传播限制不被单次调用放宽 | 仅 `list_append=True` 时成立 | 选型并管控显式 `None` 清空行为、自行去重 |
| 引用对象存在且合法 | ❌（构造期/查询期才报错） | 保证 Identity、marking-definition 在对应数据源中可用 |

---

## 5. 保留现有创建语义的接入方案

以下方案均**不修改 stix2 库代码、不改变 `ObjectFactory.create` 既有的合并/覆盖语义**，可直接在当前版本落地。

### 5.1 方案 A（首选）：一机构一工厂一环境，零库改动

每家机构持有**私有**的 `ObjectFactory` + `Environment` + 独立 `MemoryStore`，对外只暴露自己的环境对象：

```python
from stix2 import Environment, MemoryStore, ObjectFactory
from stix2.v21 import Report, TLP_RED, TLP_GREEN

def _build_agency_env(identity_id, tlp_marking):
    # 传入前对可变入参做拷贝，切断构造期别名（见 4.2 第 4 点）
    factory = ObjectFactory(
        created_by_ref=identity_id,
        object_marking_refs=list(tlp_marking),  # 不要把外部长期持有的列表直接交出去
        list_append=True,   # 机构强制 TLP 随每份报告保留，调用方只能加码不能放宽
    )
    return Environment(factory=factory, store=MemoryStore())  # 显式传工厂，不碰缺省单例

agency_alpha = _build_agency_env("identity--<uuid-A>", [TLP_RED])
agency_bravo = _build_agency_env("identity--<uuid-B>", [TLP_GREEN])

# 各自生产报告，默认创建者与标记天然隔离；object_refs 等工厂不管理的属性照常显式给出
report = agency_alpha.create(
    Report, name="...", published="2026-12-04T00:00:00Z", object_refs=[...],
)
```

落地规则：

- **禁止**把同一个工厂实例传给两个 Environment，**禁止**依赖 `Environment()` 的缺省工厂，**禁止**使用 `stix2.workbench` 的全局 `create`/`set_default_*`。
- 调用方的逐次覆盖仍走原有 kwarg 语义，无需任何适配：标量传值即覆盖、传 `None` 即清除；列表按工厂的 `list_append` 合并或替换。
- 若某条业务线需要调用方完全掌控标记（替换语义），为该业务线另建一个 `list_append=False` 的工厂，而不是改动共享工厂。
- 机构的 Identity 与 marking-definition 写入本机构自己的 store，保证 `creator_of()` 等反查可用。

### 5.2 方案 B：应用层加一层薄上下文封装（推荐与 A 组合）

在机构自己的代码里增加 `AgencyContext`，内部仍然是标准的 `Environment.create`，对外把"显式 `None` 会清空默认标记""列表不去重"等陷阱收敛成显式策略。这层封装不触碰 stix2，只做参数预检（例如拒绝在未授权时把 `object_marking_refs=None` 透传、合并前去重）：

```python
class AgencyContext:
    def __init__(self, env, allow_clear_markings=False):
        self._env = env
        self._allow_clear = allow_clear_markings

    def create_report(self, cls, **kwargs):
        if not self._allow_clear and kwargs.get("object_marking_refs") is None:
            raise PermissionError("clearing agency default markings is not permitted")
        return self._env.create(cls, **kwargs)
```

### 5.3 方案 C（可选的库内增强，向后兼容，当前并非必需）

如果未来希望把部分调用方责任收归库内，可在**不改变任何现有默认行为**的前提下考虑：

1. `ObjectFactory.__init__` 与各 setter 对可变入参做一次 `copy.deepcopy`，消除构造期别名（现状只有 `create()` 深拷贝）；
2. 给 `create()` 增加可选关键字 `list_append=None`，缺省回退工厂级设置，实现按调用切换合并策略；
3. `Environment.__init__` 的 `factory` 默认值改为 `None` 并在体内惰性 `ObjectFactory()`，消除跨 Environment 的缺省单例共享；
4. 合并列表时可选去重。

这些都是增量增强：不传新参数时行为与现状逐字节一致，现有测试（`test_environment.py` 中 `test_object_factory_*` 系列）应全部保持通过。但就两家机构同进程的诉求而言，**方案 A + B 已经足够，方案 C 不是前置条件**。

---

## 6. 结论

- 最终情报的组成规则是确定且可解释的：**默认值深拷贝为基底，显式标量整体覆盖、显式列表按 `list_append` 决定合并或替换、显式 `None` 清除该属性**；`created_by_ref` 永远是替换语义，`object_marking_refs` 的合并策略是唯一能影响机构强制限制是否被保留的开关。
- 库已经保证了**工厂实例之间、连续创建之间、默认值调整与已创建对象之间、数据源之间**的隔离；但**共享工厂、缺省工厂单例、workbench 全局单例、构造期可变别名**四条路径上的隔离责任在调用方。
- 同进程服务两家机构的正确姿态是：每家机构私有 `ObjectFactory` + `Environment` + store，默认 `list_append=True` 保住传播限制下限，传入可变默认值前自行拷贝，不使用 workbench 全局层；需要按调用放宽限制时通过显式 kwarg（或机构内的替换语义工厂）完成，并用应用层封装守住"显式 `None` 可清空默认标记"这一边界。
