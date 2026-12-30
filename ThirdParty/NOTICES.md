# Third-Party Notices

OpenWrt-MCP is licensed under `GPL-3.0-only` (Copyright (C) 2026 KyleCyaN).

`libubox`, `libubus`, and `libuci` are statically linked into the router binary (`openwrt-mcp` for OpenWrt). Section 3 of `LGPL-2.1` permits distributing a copy of an LGPL-2.1 library under the terms of GPL version 2 or any later version, so they can be combined with `GPL-3.0-only` code. GPL-licensed utility sources such as `cli.c` are not compiled into the binary. The desktop client (`Desktop/`) does not include any of these three libraries; its static Linux build includes the GNU C Library.

## libubox

- **Purpose**: Core OpenWrt utility library (event loop, blobmsg, lists, AVL trees, base64, MD5) statically linked into the router binary.
- **Source**: https://github.com/openwrt/libubox
- **Commit**: `ff13b89e82e64cdd7853419504e51ec0c7e487e0`
- **License**: ISC (`avl.c`, `avl.h`, and `list.h` are BSD-licensed; `base64.c` and `md5.c` carry their own notices).
- **Copyright & License Text**:

```text
Copyright (c) 1996 by Internet Software Consortium.
Copyright (c) 2001 Alexander Peslyak and it is hereby released to the
Copyright (C) 2010-2012 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2010-2013 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2010-2016 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2010 Felix Fietkau <nbd@openwrt.org>
Copyright (c) 2010 Henning Rogge <hrogge@googlemail.com>
Copyright (c) 2010 Isilon Systems, Inc.
Copyright (c) 2010 iX Systems, Inc.
Copyright (c) 2010 Panasas, Inc.
Copyright (C) 2010 Steven Barth <steven@midlink.org>
Copyright (C) 2011-2012 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2011-2013 Felix Fietkau <nbd@openwrt.org>
Copyright (c) 2011 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2012 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2013 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2014 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2015 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2015 Jo-Philipp Wich <jow@openwrt.org>
Copyright (C) 2023 Felix Fietkau <nbd@nbd.name>
Portions Copyright (c) 1995 by International Business Machines, Inc.
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
---
/*
 * PacketBB handler library (see RFC 5444)
 * Copyright (c) 2010 Henning Rogge <hrogge@googlemail.com>
 * Original OLSRd implementation by Hannes Gredler <hannes@gredler.at>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * * Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 * * Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in
 *   the documentation and/or other materials provided with the
 *   distribution.
 * * Neither the name of olsr.org, olsrd nor the names of its
 *   contributors may be used to endorse or promote products derived
 *   from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * Visit http://www.olsr.org/git for more information.
 *
 * If you find this software useful feel free to make a donation
 * to the project. For more information see the website or contact
 * the copyright holders.
 */
---
/*-
 * Copyright (c) 2011 Felix Fietkau <nbd@openwrt.org>
 * Copyright (c) 2010 Isilon Systems, Inc.
 * Copyright (c) 2010 iX Systems, Inc.
 * Copyright (c) 2010 Panasas, Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice unmodified, this list of conditions, and the following
 *    disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
--- base64.c
/*
 * base64 - libubox base64 functions
 *
 * Copyright (C) 2015 Felix Fietkau <nbd@openwrt.org>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*	$OpenBSD: base64.c,v 1.7 2013/12/31 02:32:56 tedu Exp $	*/

/*
 * Copyright (c) 1996 by Internet Software Consortium.
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND INTERNET SOFTWARE CONSORTIUM DISCLAIMS
 * ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL INTERNET SOFTWARE
 * CONSORTIUM BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL
 * DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR
 * PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS
 * ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS
 * SOFTWARE.
 */

/*
 * Portions Copyright (c) 1995 by International Business Machines, Inc.
 *
 * International Business Machines, Inc. (hereinafter called IBM) grants
 * permission under its copyrights to use, copy, modify, and distribute this
 * Software with or without fee, provided that the above copyright notice and
 * all paragraphs of this notice appear in all copies, and that the name of IBM
 * not be used in connection with the marketing of any product incorporating
 * the Software or modifications thereof, without specific, written prior
 * permission.
 *
 * To the extent it has a right to do so, IBM grants an immunity from suit
 * under its patents, if any, for the use, sale or manufacture of products to
 * the extent that such products are used for performing Domain Name System
 * dynamic updates in TCP/IP networks by means of the Software.  No immunity is
 * granted for any product per se or for any other function of any product.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", AND IBM DISCLAIMS ALL WARRANTIES,
 * INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE.  IN NO EVENT SHALL IBM BE LIABLE FOR ANY SPECIAL,
 * DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER ARISING
 * OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE, EVEN
 * IF IBM IS APPRISED OF THE POSSIBILITY OF SUCH DAMAGES.
 */
--- md5.c
/*
 * Copyright (C) 2014 Felix Fietkau <nbd@openwrt.org>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/*
 * This is an OpenSSL-compatible implementation of the RSA Data Security, Inc.
 * MD5 Message-Digest Algorithm (RFC 1321).
 *
 * Homepage:
 * http://openwall.info/wiki/people/solar/software/public-domain-source-code/md5
 *
 * Author:
 * Alexander Peslyak, better known as Solar Designer <solar at openwall.com>
 *
 * This software was written by Alexander Peslyak in 2001.  No copyright is
 * claimed, and the software is hereby placed in the public domain.
 * In case this attempt to disclaim copyright and place the software in the
 * public domain is deemed null and void, then the software is
 * Copyright (c) 2001 Alexander Peslyak and it is hereby released to the
 * general public under the following terms:
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted.
 *
 * There's ABSOLUTELY NO WARRANTY, express or implied.
 *
 * (This is a heavily cut-down "BSD license".)
```

## libubus (from ubus)

- **Purpose**: OpenWrt micro bus client library statically linked into the router binary.
- **Source**: https://github.com/openwrt/ubus
- **Commit**: `24864e7840b3a02a9ef76284a373f6b2f00b8a9b`
- **License**: `LGPL-2.1-only` (full text in [LGPL-2.1.txt](LGPL-2.1.txt)).
- **Copyright**:

```text
Copyright (C) 2011-2012 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2011-2014 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2011 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2015 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2015 John Cripin <blogic@openwrt.org>
Copyright (C) 2015 John Crispin <blogic@openwrt.org>
Copyright (C) 2018 Hans Dedecker <dedeckeh@gmail.com>
```

## libuci (from uci)

- **Purpose**: OpenWrt Unified Configuration Interface library statically linked into the router binary.
- **Source**: https://github.com/openwrt/uci
- **Commit**: `66127cd76c5d0bd46d5a90302cc6110f53a4e2f8`
- **License**: `LGPL-2.1-only` (full text in [LGPL-2.1.txt](LGPL-2.1.txt)).
- **Copyright**:

```text
Copyright (C) 2008-2009 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2008 Felix Fietkau <nbd@openwrt.org>
Copyright (C) 2012-2013 Felix Fietkau <nbd@openwrt.org>
```

## json-c

- **Purpose**: JSON library dynamically linked from the target OpenWrt system (`DEPENDS:=+libjson-c`); not bundled into this project's binaries.
- **Source**: https://github.com/json-c/json-c
- **License**: MIT (Expat)
- **Copyright & License Text**:

```text
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: json-c
Upstream-Contact: <michael@metaparadigm.com>
Source: https://github.com/json-c/json-c/wiki

Files: *
Copyright: 2004-2005, 2013 Metaparadigm Pte. Ltd. <michael@metaparadigm.com>,
           2009-2012 Hewlett-Packard Development Company, L.P.,
           2012,2017-2022 Eric Haszlakiewicz
License: Expat

Files: json_pointer.c json_pointer.h
Copyright: 2016, Alexandru Ardelean
License: Expat

Files: debug.h json.h.cmakein linkhash.* printbuf.* json_tokener.c
Copyright: 2004-2005, Metaparadigm Pte. Ltd. <michael@metaparadigm.com> Michael Clark <michael@metaparadigm.com>
           2008-2009, Yahoo! Inc.
           2009 Hewlett-Packard Development Company, L.P.
License: Expat

Files: debian/*
Copyright: 2009, Fabien Boucher <fabien.dot.boucher@gmail.com>
           2018, Nicolas Braud-Santoni <nicolas@braud-santoni.eu>
           2020-2022, Nicolas Mora <babelouest@debian.org>
License: Expat

License: Expat
 Permission is hereby granted, free of charge, to any person obtaining a
 copy of this software and associated documentation files (the "Software"),
 to deal in the Software without restriction, including without limitation
 the rights to use, copy, modify, merge, publish, distribute, sublicense,
 and/or sell copies of the Software, and to permit persons to whom the
 Software is furnished to do so, subject to the following conditions:
 .
 The above copyright notice and this permission notice shall be included
 in all copies or substantial portions of the Software.
 .
 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 SOFTWARE.
```

## GNU C Library (glibc)

- **Purpose**: C library statically linked into the Linux `x86_64` desktop program only. The Windows desktop program and the router binary do not include it.
- **Source**: https://www.gnu.org/software/libc/ (built with the Ubuntu 24.04 package `glibc` `2.39-0ubuntu8.14`)
- **License**: `LGPL-2.1-or-later` (full text in [LGPL-2.1.txt](LGPL-2.1.txt)), with some parts under other permissive licenses. The source archive attached to the release contains all copyright and license notices.
- **Relinking**: the complete source of the desktop program is available, so it can be built again with a changed version of the library; see `README.md`, section 8.4.
- **Copyright**:

```text
Copyright (C) 1991-2024 Free Software Foundation, Inc.
```

---

# 第三方声明

OpenWrt-MCP 采用 `GPL-3.0-only` 许可证（版权所有 (C) 2026 KyleCyaN）。

`libubox`、`libubus` 和 `libuci` 静态编入路由器端程序（OpenWrt 上的 `openwrt-mcp`）。`LGPL-2.1` 第 3 条允许按 GPL 第 2 版或更新版本分发，因此可以与 `GPL-3.0-only` 代码合并分发。`cli.c` 等 GPL 许可的命令行源文件没有编入本程序。电脑端程序（`Desktop/`）不含这三个库；它的 Linux 静态版本含有 GNU C 库。

## libubox

- **用途**：OpenWrt 基础工具库（事件循环、blobmsg、链表、AVL 树、base64、MD5），静态编入路由器端程序。
- **来源**：https://github.com/openwrt/libubox
- **提交号**：`ff13b89e82e64cdd7853419504e51ec0c7e487e0`
- **许可证**：ISC（其中 `avl.c`、`avl.h`、`list.h` 为 BSD 许可证，`base64.c` 和 `md5.c` 各有自己的声明）。
- **版权与许可证原文**：见上方英文部分代码块。

## libubus（来自 ubus）

- **用途**：OpenWrt 微总线客户端库，静态编入路由器端程序。
- **来源**：https://github.com/openwrt/ubus
- **提交号**：`24864e7840b3a02a9ef76284a373f6b2f00b8a9b`
- **许可证**：`LGPL-2.1-only`（全文见 [LGPL-2.1.txt](LGPL-2.1.txt)）。
- **版权行**：见上方英文部分代码块。

## libuci（来自 uci）

- **用途**：OpenWrt 统一配置接口库，静态编入路由器端程序。
- **来源**：https://github.com/openwrt/uci
- **提交号**：`66127cd76c5d0bd46d5a90302cc6110f53a4e2f8`
- **许可证**：`LGPL-2.1-only`（全文见 [LGPL-2.1.txt](LGPL-2.1.txt)）。
- **版权行**：见上方英文部分代码块。

## json-c

- **用途**：JSON 解析与生成库，软件包动态链接系统自带的版本（`DEPENDS:=+libjson-c`），不放进本项目的程序。
- **来源**：https://github.com/json-c/json-c
- **许可证**：MIT（Expat）
- **版权与许可证原文**：见上方英文部分代码块。

## GNU C 库（glibc）

- **用途**：C 语言库，只静态编入 Linux `x86_64` 电脑端程序。Windows 电脑端程序和路由器端程序不含它。
- **来源**：https://www.gnu.org/software/libc/ （使用 Ubuntu 24.04 的 `glibc` 软件包 `2.39-0ubuntu8.14`）
- **许可证**：`LGPL-2.1-or-later`（全文见 [LGPL-2.1.txt](LGPL-2.1.txt)），部分内容采用其他宽松许可证。发布页附带的源码包里有全部版权和许可证声明。
- **重新链接**：电脑端程序的完整源码已公开，可以用修改过的库重新编译；参见 `README.md` 第 8.4 节。
- **版权**：见上方英文部分代码块。
