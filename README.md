# 护肤品柜

网页：https://sophiachen00.github.io/skincare/

清单是加密的：打开网页要先输入密码，仓库里只有密文。手机和电脑的使用记录也是加密后存在 `data` 分支的 `cabinet.json` 里。

- 加密方式：PBKDF2-SHA256（600000 次）从密码派生密钥，AES-GCM-256 加密。
- 修改页面：`SKC_PW=密码 node tools/crypt.js unpack index.html src.html` 解出明文，改完再 `pack src.html index.html`。明文 `src.html` 不要提交。
