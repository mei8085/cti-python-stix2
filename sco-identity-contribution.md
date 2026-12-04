# SCO 确定性标识如何决定"身份"——python-stix2 标识生成与对象构造分析

> 分析对象：本仓库（cti-python-stix2，STIX 2.0/2.1 Python 库）
> 关键代码：`stix2/base.py`、`stix2/v21/base.py`、`stix2/v21/observables.py`、`stix2/canonicalization/Canonicalize.py`、`stix2/properties.py`、`stix2/parsing.py`
> 结论均可由仓库内脚本 `analysis/verify_sco_ids.py` 复算，运行方式见文末附录。

## 1. 问题背景与核心结论

威胁情报交换双方希望用 STIX 可观测对象（SCO，STIX Cyber Observable）的标识（`id`）做跨来源去重。一个自然的预期是"同一文件内容 → 同一 `id`"。但代码实现表明：

**SCO 的确定性标识（UUIDv5）只由该类型声明的"ID 贡献属性"（ID-contributing properties）的规范化表示决定，与对象上承载的全部描述字段是否一致无关。** 因此：

- 两个对象只要贡献属性的规范化结果相同，即使其他字段完全不同，也会得到**同一个 `id`**；
- 反过来，两个描述同一现实实体的对象，只要任一贡献属性取值不同（例如同一文件一个给 MD5、一个给 SHA-256，或 `name` 大小写/路径不同），就会得到**不同的 `id`**；
- 标识表达的是"**贡献属性快照的指纹**"，不是"完整对象的等价判定"，更不是"现实世界实体的同一性"。

## 2. 标识在对象构造流程中的位置

### 2.1 构造链路

STIX 2.1 SCO 的构造入口是 `stix2/v21/base.py` 中的 `_Observable.__init__`：

```python
# stix2/v21/base.py:12-26
class _Observable(_Observable, _STIXBase21):
    def __init__(self, **kwargs):
        super(_Observable, self).__init__(**kwargs)
        if 'id' not in kwargs:
            # Specific to 2.1+ observables: generate a deterministic ID
            id_ = self._generate_id()

            # Spec says fall back to UUIDv4 if no contributing properties were
            # given.  That's what already happened (the following is actually
            # overwriting the default uuidv4), so nothing to do here.
            if id_ is not None:
                # Can't assign to self (we're immutable), so slip the ID in
                # more sneakily.
                self._inner["id"] = id_
```

时序上有三个关键点：

1. **先跑完整的属性清洗与校验**（父类 `_STIXBase.__init__`，`stix2/base.py:118-259`）。每个属性经过对应 `Property.clean()`，例如 `HashesProperty` 会把算法别名统一成规范名并校验哈希长度（`stix2/properties.py:443-486`），`TimestampProperty` 会把时间统一成 `STIXdatetime`。进入标识计算的是**清洗后**的值。
2. **`id` 有默认值**。`IDProperty.default()` 在属性处理阶段就放了一个随机 UUIDv4（`stix2/properties.py:309-310`）。也就是说，任何 SCO 在构造中途都已持有一个 v4 id。
3. **仅当调用方没有显式传 `id` 时**，才调用 `_generate_id()`；若算出了确定性 id，就用它**覆盖**默认的 v4；若返回 `None`（没有任何贡献属性被赋值），则保留那个随机 v4。

### 2.2 标识生成算法本体

`stix2/base.py:439-474` 的 `_Observable._generate_id`：

```python
SCO_DET_ID_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")  # base.py:29

def _generate_id(self):
    id_ = None
    json_serializable_object = {}

    for key in self._id_contributing_properties:       # 只遍历声明的贡献属性
        if key in self:                                 # 且只取实际赋值的
            obj_value = self[key]
            if key == "hashes":
                serializable_value = _choose_one_hash(obj_value)   # 哈希特殊处理
                if serializable_value is None:
                    raise InvalidValueError(self, key, "No hashes given")
            else:
                serializable_value = _make_json_serializable(obj_value)
            json_serializable_object[key] = serializable_value

    if json_serializable_object:
        data = canonicalize(json_serializable_object, utf8=False)  # JCS 规范化
        uuid_ = uuid.uuid5(SCO_DET_ID_NAMESPACE, data)             # 固定命名空间 UUIDv5
        id_ = "{}--{}".format(self._type, str(uuid_))

    return id_
```

完整公式：

```
id = "<type>--" + UUIDv5(
        namespace = 00abedb4-aa42-466c-9c01-fed23315a9b7,   # STIX 固定的 SCO 确定性 ID 命名空间
        name      = JCS_Canonicalize(只含已赋值贡献属性的字典)
     )
```

固定命名空间是跨实现互操作的基础：任何符合 STIX 2.1 的实现，给定相同的贡献属性字典，都应得到同一个 UUIDv5。

## 3. 贡献属性的选择：身份只取决于一个白名单

### 3.1 各类型的贡献属性清单

每个 SCO 类用类属性 `_id_contributing_properties` 显式声明参与标识的字段（`stix2/v21/observables.py`）：

| SCO 类型 | ID 贡献属性（按声明顺序） | 源代码行 |
|---|---|---|
| `artifact` | `hashes`, `payload_bin` | observables.py:51 |
| `autonomous-system` | `number` | :77 |
| `directory` | `path` | :102 |
| `domain-name` | `email-addr` 同类：`value` | :122 |
| `email-addr` | `value` | :143 |
| `email-message` | `from_ref`, `subject`, `body` | :193 |
| `file` | `hashes`, `name`, `parent_directory_ref`, `extensions` | :374 |
| `ipv4-addr` / `ipv6-addr` / `mac-addr` / `url` | `value` | :399/:420/:439/:705 |
| `mutex` | `name` | :458 |
| `network-traffic` | `start`, `end`, `src_ref`, `dst_ref`, `src_port`, `dst_port`, `protocols`, `extensions` | :563 |
| `process` | **`[]`（空，永远回退 UUIDv4）** | :648 |
| `software` | `name`, `cpe`, `swid`, `vendor`, `version` | :686 |
| `user-account` | `account_type`, `user_id`, `account_login` | :751 |
| `windows-registry-key` | `key`, `values` | :788 |
| `x509-certificate` | `hashes`, `serial_number` | :845 |

自定义 SCO 通过 `CustomObservable(..., id_contrib_props=[...])` 显式传入；不传则默认为空列表（`stix2/custom.py:64-75`），即自定义类型默认不具备确定性标识。

### 3.2 白名单机制的三个直接后果

1. **非贡献属性对身份不可见。** `email-addr` 的 `display_name`、`file` 的 `size`/`mtime`/`magic_number_hex`、所有对象的 `defanged`/`object_marking_refs`/`granular_markings` 等，无论怎么变都不影响 `id`。实测：

   ```text
   EmailAddress(value="john@example.com", display_name="Johnny Doe")
   EmailAddress(value="john@example.com", display_name="Janey Doe")
   → 两个 id 完全相同：email-addr--7165e2a9-671f-585d-b1e1-ca59c671d934
   ```

2. **缺失的贡献属性直接缺席，而不是以 null 占位。** 循环里有 `if key in self` 过滤（`base.py:452`），且 STIX 对象不允许 null 值（`_make_json_serializable` 遇 `None` 抛错，`base.py:521-522`）。所以 `email-message` 只给 `subject` 时，规范化输入只有 `{"subject":"hello"}`，`from_ref`/`body` 不出现。这意味着"只填了 subject"与"填了 subject 且填了 body"是两个不同的 id——**属性集合本身就是身份输入的一部分**。

3. **没有任何贡献属性可赋值时，身份退化为随机。** `process` 的贡献列表为空，任何两个 Process 实例（即使 `pid`、`command_line` 全同）都得到不同的 UUIDv4。`email-message` 只给必填的 `is_multipart` 时同理。实测两个相同 `pid=1234` 的 Process 的 UUID version 均为 4 且互不相等。

## 4. 哈希优先规则：`_choose_one_hash`

`hashes` 是唯一被特殊处理的贡献属性。`stix2/base.py:484-498`：

```python
def _choose_one_hash(hash_dict):
    if "MD5" in hash_dict:
        return {"MD5": hash_dict["MD5"]}
    elif "SHA-1" in hash_dict:
        return {"SHA-1": hash_dict["SHA-1"]}
    elif "SHA-256" in hash_dict:
        return {"SHA-256": hash_dict["SHA-256"]}
    elif "SHA-512" in hash_dict:
        return {"SHA-512": hash_dict["SHA-512"]}
    else:
        k = next(iter(hash_dict), None)      # 自定义/其他算法：取字典首个键
        if k is not None:
            return {k: hash_dict[k]}
    return None
```

规则与后果：

- **优先级固定为 MD5 → SHA-1 → SHA-256 → SHA-512 → 字典首个键。** 一个同时带三种哈希的 File，标识输入里只保留 MD5，其余哈希被丢弃。实测 `File(name="x", hashes={MD5, SHA-1, SHA-256})` 与 `File(name="x", hashes={MD5})` 的 id 相同。
- **同一文件内容，仅因提供的哈希算法不同，就会得到不同 id。** 这正是"相同内容不一定得到同一标识"最典型的来源：

  ```text
  File(name="x", hashes={"SHA-1":  <空文件 SHA-1>})  → file--2ea80bcd-52ec-...
  File(name="x", hashes={"SHA-256":<空文件 SHA-256>}) → file--5bd08cbd-84f4-...
  ```

  两个哈希都正确描述同一个空文件，但标识不同。交换双方若一方只采 MD5、另一方只采 SHA-256，去重键天然对不齐。
- **非标准算法（如 `WHIRLPOOL`、`SSDEEP`）走 `next(iter(...))` 兜底**，取清洗后字典的首个键。`HashesProperty.clean` 对未识别算法原样保留键名（`properties.py:471-477`，非规范算法需要 `allow_custom=True`）。该兜底依赖字典顺序，跨语言实现时存在互操作风险，应避免在去重主键场景依赖。
- **空 `hashes={}` 会报错**：`_choose_one_hash` 返回 `None` 后 `_generate_id` 抛 `InvalidValueError`（实测错误信息为 `must not be empty`，校验在属性清洗阶段即触发）。
- 注意 `artifact` 同时把 `hashes` 和 `payload_bin` 列为贡献属性，二者**同时出现时都会进入**规范化字典（哈希只做"选一个"的压缩，不会压制 `payload_bin`）。

## 5. 规范化编码：JCS 如何把字典变成确定的字节串

规范化由 `stix2/canonicalization/Canonicalize.py` 完成，是 [RFC 8785 JCS（JSON Canonicalization Scheme）](https://www.rfc-editor.org/rfc/rfc8785) 风格的实现，`canonicalize(obj, utf8=False)` 返回字符串（`Canonicalize.py:477-481`）。

### 5.1 规范化规则及其对身份的影响

1. **对象键递归排序**，排序依据是键的 UTF-16BE 码元序列（`Canonicalize.py:387`：`sorted(dct.items(), key=lambda kv: kv[0].encode('utf-16_be'))`）。因此大写字母排在小写前：`{"b":1,"a":2,"A":3}` → `{"A":3,"a":2,"b":1}`。**调用方构造对象时的属性书写顺序对 id 没有影响**（实测 File 调换 `name`/`hashes` 顺序得到相同 id）。
2. **数组保持原有顺序**，不排序：`{"l":[3,1,2]}` 原样输出。因此 `network-traffic.protocols`、`windows-registry-key.values` 等列表型贡献属性对元素顺序敏感——语义相同但顺序不同会产生不同 id。
3. **无空白、紧凑分隔符** `(',', ':')`（`Canonicalize.py:129`）。
4. **数字按 ES6/ECMAScript 数字格式序列化**（`NumberToJson.convert2Es6Format`），整数 `1.0` 输出 `1`，`1e100` 输出 `1e+100`，消除 Python 与其他语言的数字表示差异。
5. **字符串不做 ASCII 转义**（`ensure_ascii=False`），非 ASCII 字符（如 `é`、中文）原样保留，只转义控制字符与引号（`Canonicalize.py:40-51`）。早期版本曾有 unicode 缺陷（CHANGELOG 1.2.1，#300），现版本已修复。
6. **非 JSON 原生类型先经 `_make_json_serializable` 预处理**（`base.py:506-553`）：
   - 嵌套的 STIX 对象（如 `extensions` 里的 `windows-pebinary-ext`、`values` 里的注册表值类型）被递归转成普通 dict；
   - 时间戳 `STIXdatetime` 经 `STIXJSONEncoder` 转成**规范的 STIX 时间字符串**，并剥掉 JSON 字符串引号再交给 canonicalizer 统一转义（`base.py:544-551`）。实测 `start="2022-01-01T00:00:00.000Z"` 进入规范化时为 `"start":"2022-01-01T00:00:00Z"`；
   - 递归处理 list/dict，int/float/str/bool 原样保留。

### 5.2 一个完整的可复算推导

以 `IPv4Address(value="1.2.3.4")` 为例：

```text
步骤 1  贡献属性过滤        → {"value": "1.2.3.4"}
步骤 2  JCS 规范化(utf8=False) → {"value":"1.2.3.4"}
步骤 3  UUIDv5(00abedb4-aa42-466c-9c01-fed23315a9b7, 上式)
                             → 0198f97b-e65d-5025-87e5-58bc39d4bdb4
步骤 4  拼类型前缀          → ipv4-addr--0198f97b-e65d-5025-87e5-58bc39d4bdb4
```

与库构造结果逐字节一致（`analysis/verify_sco_ids.py` 场景 7 实测相等）。更复杂的嵌套扩展向量（上游测试 `test_id_gen_recursive_dict_conversion_1`）复算如下，其 id 固定为 `file--ced31cd4-bdcb-537d-aefa-92d291bfc11d`：

```json
{"extensions":{"windows-pebinary-ext":{"machine_hex":"014c","pe_type":"exe","sections":[{"entropy":7.980693,"hashes":{"SHA-256":"6e3b6f3978e5cd96ba7abee35c24e867b7e64072e2ecb22d0ee7a6e6af6894d0"},"name":".data","size":4096}]}},"hashes":{"SHA-256":"841a8921140aba50671ebb0770fecc4ee308c4952cfeff8de154ab14eeef4649"},"name":"example.exe"}
```

任何系统只需用同一命名空间对该字符串做 UUIDv5，即可独立算出相同 id，无需依赖本库。

## 6. "标识身份"与"完整对象等价"的差别

| 维度 | 确定性 `id`（UUIDv5） | 完整对象等价 / 语义等价 |
|---|---|---|
| 输入 | 仅 `_id_contributing_properties` 中实际赋值的字段 | 全部属性（含扩展、标记、自定义字段） |
| 算法 | 确定性：JCS + 固定命名空间 UUIDv5，无阈值 | 库内另有 `stix2.equivalence.object.object_similarity/object_equivalence`，按属性权重打分并与阈值（默认 70）比较，支持时间窗口、列表部分匹配、引用递归解引用（`stix2/equivalence/object/__init__.py:14-74`） |
| 非贡献字段差异 | 不可见，id 不变 | 降低相似度甚至判不等 |
| 贡献字段的细微差异（大小写、空白、列表顺序、哈希算法选择） | 逐字节敏感，直接产生不同 id | 可能仍被判为语义等价（如部分字符串匹配） |
| 用途 | 全局唯一引用、跨系统去重键 | 分析层面的"是否描述同一事物"判断 |
| 输出稳定性 | 同输入必同输出，可离线复算 | 依赖权重/阈值配置，结果是概率性分数 |

实测对照：`IPv4Address(value="1.2.3.4")` 与 `IPv4Address(value="1.2.3.4 ")`（尾部多一个空格）是两个不同的确定性 id，尽管二者在语义上显然指同一地址。**因此 `id` 相等是对象"贡献属性规范化快照相等"的充分证据，但 `id` 不等不能证明两个对象描述的是不同实体。** 把 id 直接当作完整对象等价判据，会同时产生两类错误：

- **误合（false merge）**：非贡献属性不同但贡献属性相同的对象被去重成一条，丢失 `display_name`、标记、时间戳等差异化情报；
- **漏合（false duplicate）**：同一实体因贡献属性采集口径不同（哈希算法不同、文件名路径不同、列表顺序不同）而产生多个 id，去重失败。

## 7. 旧格式（STIX 2.0）迁入的责任边界

### 7.1 2.0 与 2.1 的结构性差异

- **STIX 2.0 的 SCO 没有顶层 `id` 属性**。`stix2/v20/observables.py` 中所有可观测类（如 `IPv4Address`，v20/observables.py:336-348）的 `_properties` 里没有 `IDProperty`，也没有 `_id_contributing_properties`；`stix2/v20/base.py` 的 `_Observable` 是空壳，不做任何 id 生成。2.0 SCO 只能嵌在 `observed-data.objects` 字典里，以 `"0"`、`"1"` 这类**本地作用域键**被同对象内的 `*_ref` 引用（`ObservableProperty.clean`，`properties.py:723-767`）。
- 2.0 的标识校验只接受 **UUIDv4**：`_check_uuid` 对 `spec_version == "2.0"` 强制 `uuid_obj.version == 4`（`properties.py:34-54`），实测给 2.0 `observed-data` 传 UUIDv5 会被 `InvalidValueError` 拒绝。
- 2.1 放宽为只要求 RFC 4122 variant（v4/v5 均可），这正是 UUIDv5 确定性标识能够引入的前提。

### 7.2 迁入 2.1 时各方的责任划分

库的行为边界（已实测）：

1. **解析（`stix2.parse` / `dict_to_stix2`）保留输入中已有的 `id`，不会重算、不会校验它与属性是否自洽。** `v21/base.py:16` 的判断是 `if 'id' not in kwargs`；只要输入带 id，`_generate_id` 完全不执行，`IDProperty.clean` 只校验前缀（`<type>--`）和 UUID 形态（`properties.py:57-87`）。实测给 `email-addr` 传一个任意合法 v4 id 会被原样保留，即使按属性本应算出另一个 v5 id。
2. **只有输入不带 id 时，库才生成确定性 id。** 解析无 id 的 2.1 SCO 字典，自动得到与手工复算一致的 UUIDv5。
3. 版本探测规则（`utils.py:317-357` `detect_spec_version`）：无 `id` 的可观测对象判为 2.0；有 id 且类型属于 2.1 SCO 注册表的判为 2.1。迁移数据若漏带 id，会被识别为 2.0 形态。

由此得到迁移责任边界：

- **数据提供方（迁出侧）**负责为每个 2.0 SCO 分配稳定的 2.1 标识。两种策略任选其一并保持全量一致：
  - *重算策略*：丢弃本地键，按 2.1 规则用贡献属性 + JCS + 固定命名空间重算 UUIDv5。优点是与其他来源天然可去重；代价是同一实体的多个历史副本若贡献属性口径不一致仍会分裂，且必须保证重算时属性已完成规范化清洗（时间格式、哈希算法名、base64 等）。
  - *沿用策略*：为原有本地键映射出合法的 RFC 4122 UUID（例如对稳定键做 v5），显式写入 `id`。库会原样接受，引用稳定性最好，但与外部来源的确定性 id 不在同一命名空间语义下，跨源去重需要额外映射表。
- **库本身不承担**：2.0→2.1 的 id 补全、本地键到全局 id 的映射、以及"输入 id 与贡献属性是否匹配"的一致性审计。仓库自带的 `determinsitic-id-checker.py` 演示了审计方法：先删掉输入 id 再 `parse`，对比重算 id 与原始 id。
- **消费方（迁入侧）**不应假设收到的 id 一定是按贡献属性算出的 v5；需要区分"厂商标识（任意合法 UUID）"与"规范确定性标识（可复算 v5）"，对前者保留原值、不要覆盖。

### 7.3 真实数据佐证

对仓库自带的 `sco-examples-bundle.json` 运行 `determinsitic-id-checker.py`：其中 3 个 `value` 同为 `198.51.100.3`、原始 id 各不相同的 `ipv4-addr`，删除 id 重算后**全部收敛到 `ipv4-addr--28bb3599-77cd-5a82-a950-b5bc3caf07c4`**。这同时证明了两件事：(a) 确定性标识具备跨记录去重能力；(b) 交换来的原始 id 与规范 id 可能系统性不一致，去重前必须先做归一化处理。

## 8. 调用方显式提供标识时的责任边界

结合 `v21/base.py:16`、`IDProperty` 与实测：

1. **显式 id 优先，库不重算。** 传入 `id="file--1111..."` 构造 File，即使按 `hashes`/`name` 会算出另一个 id，对象仍保留显式值，且库不发出任何警告。
2. **库只做形态校验**：类型前缀必须匹配（给 `email-addr` 传 `file--...` 前缀会被 `InvalidValueError` 拒绝），UUID 部分必须满足 RFC 4122 variant；`interoperability=True` 时进一步收紧为纯 8-4-4-4-12 十六进制格式（`properties.py:24-26, 45-46`）。
3. **调用方承担全部语义责任**：
   - 保证该 id 在交换域内稳定且唯一，重复使用同一个显式 id 即代表调用方主张"同一对象"；
   - 保证 id 与贡献属性自洽（库不会代劳）；若希望与其他 STIX 实现互操作去重，应自行按 JCS+UUIDv5 规则计算并传入，或干脆不传 id 让库生成；
   - 不可变对象一旦构造，id 不可修改（`_STIXBase.__setattr__` 抛 `ImmutableError`，`base.py:285-288`），纠偏只能重新构造。
4. **去重系统的接入原则**：把"调用方提供的 id"当作不透明引用保存，把"按贡献属性复算的 id"当作独立的规范化去重键，两者分栏存储，不要互相覆盖。

## 9. 保持既有引用稳定的去重接入策略

目标：在不破坏任何已发出 `id` 引用（SRO 的 `*_ref`、`contains_refs`、报告 `object_refs` 等）的前提下，引入基于确定性标识的去重。

### 9.1 推荐架构：双标识 + 归一化层

1. **原样保留来源 id（source id），永不重写。** 所有既有引用继续指向原 id，保证历史链接不断。
2. **新增一个规范化去重键（canonical key）**，在入库管道中对每条 SCO 执行：
   - 用库构造对象但不传 id（或对已解析对象复刻 `_generate_id` 逻辑：取贡献属性 → `_make_json_serializable` → `canonicalize(utf8=False)` → `uuid5(SCO_DET_ID_NAMESPACE, ...)`）；
   - 记录重算结果与原 id 的映射；重算返回 `None` 的（无贡献属性，如 Process）标记为"不可确定性去重"，保留 v4 并排除出自动合并。
3. **以 canonical key 建合并组，以 source id 维护引用图。** 对外输出时，组内选择一个主 id（优先选可复算的 v5），通过别名表（alias map）把其他 id 解析到主 id；引用解析层做 id → 主 id 的间接寻址，而不是物理改写历史对象。
4. **合并冲突按字段分治**：同 canonical key 的对象只保证贡献属性快照相同，非贡献属性可能互补或矛盾。合并时对非贡献字段做 union/保留多值，不要假设整条对象相等（见第 6 节误合风险）。

### 9.2 针对哈希口径不一致的专项措施

`_choose_one_hash` 的固定优先级意味着"同文件不同算法子集"会天然分裂。去重侧应在 canonical key 之外增加**内容哈希二级索引**：

- 抽取对象上全部算法的哈希值（而不是只看入选的那一个），按 `算法→值` 建立反向索引；
- 任意一种哈希值相等即作为候选合并信号，再结合 `name`、`parent_directory_ref` 等上下文确认；
- 尽量在采集侧统一输出 SHA-256（或同时输出 MD5+SHA-256），使库的优先级选择稳定落在同一算法上。

### 9.3 规范化采集约定（让确定性 id 真正可比）

- 字符串型 `value`/`name`/`path` 在入库前统一 trim、大小写与编码（id 对尾部空格、大小写逐字节敏感，实测可证）；
- 列表型贡献属性（`protocols`、`values`）规定固定排序规则后再构造对象；
- 时间戳统一走库的 `TimestampProperty` 清洗，避免不同精度字符串产生不同 id；
- 跨语言/跨平台系统交换时，避免依赖自定义哈希的 `next(iter)` 兜底，自定义 SCO 显式声明 `id_contrib_props`。

### 9.4 上线步骤建议

1. 影子运行：只重算、只记录 canonical key 与合并组，不改变任何现有 id 与引用；
2. 用 `determinsitic-id-checker.py` 同款方法统计存量数据中"原 id ≠ 重算 id"的比例与碰撞组规模，评估误合/漏合；
3. 建立别名表与引用间接解析，先在查询侧启用"按组折叠"展示；
4. 新数据默认不传 id 走库的 v5 生成；历史数据保持原 id 并挂别名；
5. 对 `process` 等无贡献属性的类型维持 v4，不纳入自动确定性去重。

## 附录 A：关键代码索引

| 功能 | 位置 |
|---|---|
| 确定性 ID 命名空间常量 | `stix2/base.py:29` |
| `_generate_id` 主流程 | `stix2/base.py:439-474` |
| 哈希选择优先级 | `stix2/base.py:484-498` |
| JSON 可序列化转换（含时间戳处理） | `stix2/base.py:506-553` |
| 2.1 构造时触发/覆盖 id | `stix2/v21/base.py:12-26` |
| 各 SCO 贡献属性声明 | `stix2/v21/observables.py`（见第 3.1 节行号） |
| 自定义 SCO 贡献属性 | `stix2/custom.py:64-75` |
| JCS 规范化 | `stix2/canonicalization/Canonicalize.py:477-481`（键排序 :387） |
| `IDProperty` 默认 v4 与校验 | `stix2/properties.py:298-310`、`:34-87` |
| 哈希算法名规范化 | `stix2/properties.py:443-486` |
| 2.0 SCO 无 id / 2.0 强制 v4 | `stix2/v20/observables.py`、`stix2/properties.py:50-52` |
| 解析保留原 id | `stix2/parsing.py:45-99`、`stix2/v21/base.py:16` |
| 版本探测 | `stix2/utils.py:317-357` |
| 语义等价（对照机制） | `stix2/equivalence/object/__init__.py:14-74` |
| 官方重算检查器 | `determinsitic-id-checker.py` |
| 上游确定性 ID 测试（18 项，全过） | `stix2/test/v21/test_deterministic_ids.py` |

## 附录 B：复算环境与复现步骤

```bash
# 1. 在工作区内置 venv 安装运行时依赖（系统 Python 受 PEP 668 保护）
python3 -m venv .venv-sco
.venv-sco/bin/pip install simplejson requests stix2-patterns pytz pytest pytest-mock

# 2. 运行本报告的逐步复算脚本（打印贡献字典、JCS 字符串、库 id 与手工复算 id 对照）
.venv-sco/bin/python analysis/verify_sco_ids.py

# 3. 运行上游测试
.venv-sco/bin/python -m pytest stix2/test/v21/test_deterministic_ids.py -q   # 18 passed

# 4. 对示例 bundle 做原 id 与重算 id 对照
.venv-sco/bin/python determinsitic-id-checker.py
```

最小手工复算（不依赖本库的构造器，只需任意 UUIDv5 + JCS 实现）：

```python
import uuid
from stix2.canonicalization.Canonicalize import canonicalize

namespace = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
data = canonicalize({"value": "1.2.3.4"}, utf8=False)   # '{"value":"1.2.3.4"}'
print("ipv4-addr--" + str(uuid.uuid5(namespace, data)))
# ipv4-addr--0198f97b-e65d-5025-87e5-58bc39d4bdb4
```
