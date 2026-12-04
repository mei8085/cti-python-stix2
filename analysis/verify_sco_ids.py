# -*- coding: utf-8 -*-
"""可复算的 SCO 确定性标识推导验证脚本。

逐步复现 stix2/base.py::_Observable._generate_id 的内部流程：
  1. 取 _id_contributing_properties 中实际存在的属性；
  2. hashes 走 _choose_one_hash 优先级；
  3. 其余值走 _make_json_serializable；
  4. canonicalize(JCS, utf8=False) 得到规范化字符串；
  5. uuid5(SCO_DET_ID_NAMESPACE, data) 拼上 type--。
"""
import sys
import uuid

sys.path.insert(0, "/srv/fb2/mei8085/0772-cti-python-stix2-6-3dca39ad")

import stix2
from stix2.base import (
    SCO_DET_ID_NAMESPACE,
    _choose_one_hash,
    _make_json_serializable,
)
from stix2.canonicalization.Canonicalize import canonicalize


def derive_id(sco):
    """手工复算给定 SCO 实例的确定性 ID，返回中间量。"""
    contrib = {}
    for key in sco._id_contributing_properties:
        if key in sco:
            val = sco[key]
            if key == "hashes":
                sval = _choose_one_hash(val)
            else:
                sval = _make_json_serializable(val)
            contrib[key] = sval
    canon = canonicalize(contrib, utf8=False) if contrib else None
    if canon is None:
        return contrib, None, None
    u5 = uuid.uuid5(SCO_DET_ID_NAMESPACE, canon)
    recomputed = "{}--{}".format(sco._type, str(u5))
    return contrib, canon, recomputed


def show(title, sco):
    print("=" * 78)
    print(title)
    print("-" * 78)
    contrib, canon, recomputed = derive_id(sco)
    print("贡献属性(清洗后, 仅含实际赋值的):", contrib)
    print("JCS 规范化字符串              :", canon)
    print("库生成的 id                   :", sco.id)
    print("手工复算的 id                 :", recomputed)
    print("一致                          :", recomputed == sco.id)
    if recomputed:
        u = uuid.UUID(sco.id.split("--")[1])
        print("UUID version/variant          : v{}/{}".format(u.version, u.variant))


# 1) 最简 value 型：email-addr，display_name 不参与
show(
    "1) EmailAddress: 仅 value 参与；display_name 差异不影响 ID",
    stix2.v21.EmailAddress(
        value="john@example.com",
        display_name="Johnny Doe",
    ),
)

# 2) 同 value、不同非贡献属性 -> 同 ID
a = stix2.v21.EmailAddress(value="john@example.com", display_name="A")
b = stix2.v21.EmailAddress(value="john@example.com", display_name="B")
print("=" * 78)
print("2) 同 value 不同 display_name -> ID 相等:", a.id == b.id)

# 3) File：hashes 优先级 MD5 > SHA-1 > SHA-256 > SHA-512 > 任意首个
md5 = "d41d8cd98f00b204e9800998ecf8427e"
sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
sha256 = (
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)
f_multi = stix2.v21.File(
    name="x",
    hashes={"MD5": md5, "SHA-1": sha1, "SHA-256": sha256},
)
f_md5_only = stix2.v21.File(name="x", hashes={"MD5": md5})
show("3a) File 同时给 MD5/SHA-1/SHA-256：只取 MD5", f_multi)
print("与只给 MD5 的 File ID 相等:", f_multi.id == f_md5_only.id)

f_sha256 = stix2.v21.File(name="x", hashes={"SHA-256": sha256})
f_sha1 = stix2.v21.File(name="x", hashes={"SHA-1": sha1})
show("3b) File 仅 SHA-1", f_sha1)
show("3c) File 仅 SHA-256（同一文件内容，标识不同）", f_sha256)
print("仅哈希算法不同 -> ID 不同:", f_sha1.id != f_sha256.id)

# 4) File：name + parent_directory_ref + extensions 也参与；同哈希不同 name
f1 = stix2.v21.File(name="a.exe", hashes={"SHA-256": sha256})
f2 = stix2.v21.File(name="b.exe", hashes={"SHA-256": sha256})
print("=" * 78)
print("4) 同 SHA-256 不同 name -> ID 不同:", f1.id != f2.id)
# size/mtime 等非贡献属性不影响
f3 = stix2.v21.File(
    name="a.exe", size=100, hashes={"SHA-256": sha256},
)
print("   同贡献属性、额外 size -> ID 相同:", f1.id == f3.id)

# 5) 无任何贡献属性 -> UUIDv4 回退
p1 = stix2.v21.Process(pid=1234)
p2 = stix2.v21.Process(pid=1234)
u_p1 = uuid.UUID(p1.id.split("--")[1])
print("=" * 78)
print("5) Process 的 _id_contributing_properties = [] -> 回退 UUIDv4")
print("   pid 相同但两个 id:", p1.id, p2.id)
print("   相等:", p1.id == p2.id, "| version:", u_p1.version)

# 6) EmailMessage：部分贡献属性缺失时，只哈希实际存在的键
e1 = stix2.v21.EmailMessage(is_multipart=False, subject="hello")
show("6) EmailMessage 只给 subject（from_ref/body 缺失，不进规范化）", e1)

# 7) 时间戳规范化：NetworkTraffic 的 start 被转成规范字符串
nt = stix2.v21.NetworkTraffic(
    protocols=["tcp"],
    src_ref="ipv4-addr--00000000-0000-4000-8000-000000000001",
    dst_ref="ipv4-addr--00000000-0000-4000-8000-000000000002",
    src_port=1234,
    dst_port=80,
    start="2022-01-01T00:00:00.000Z",
)
show("7) NetworkTraffic: 时间戳/列表/引用如何进入规范化", nt)

# 8) 调用方提供 id：库不再生成
given = "file--11111111-1111-4111-8111-111111111111"
fg = stix2.v21.File(id=given, name="a.exe", hashes={"SHA-256": sha256})
print("=" * 78)
print("8) 调用方显式给 id -> 原样保留:", fg.id == given, fg.id)
_, _, recomputed = derive_id(fg)
print("   与按属性复算结果不同也被接受:", fg.id != recomputed)

# 9) v2.0 SCO：无顶层 id；仅在 observed-data.objects 里以本地键作用域标识
o20 = stix2.v20.IPv4Address(value="1.2.3.4")
print("=" * 78)
print("9) STIX 2.0 IPv4Address 的属性键:", list(o20.keys()), "-> 无 id 字段")
od = stix2.v20.ObservedData(
    first_observed="2022-01-01T00:00:00Z",
    last_observed="2022-01-01T00:00:00Z",
    number_observed=1,
    objects={
        "0": o20,
    },
)
u20 = uuid.UUID(od.id.split("--")[1])
print("   observed-data 本身有 UUIDv4 id:", od.id, "| version:", u20.version)
print("   SCO 只以本地键 '0' 被引用:", list(od.objects.keys()))

# 10) 自定义哈希算法（WHIRLPOOL）走 fallback：next(iter(...))
whirl = "a" * 128
fw = stix2.v21.File(
    allow_custom=True, name="x", hashes={"WHIRLPOOL": whirl},
)
show("10) 非标准哈希 WHIRLPOOL：fallback 取字典首个键", fw)
