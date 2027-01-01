# Quiche ECH

服务端用 [`CertStore::with_ech_key`](src/quiche/tls.rs) 配置二进制 ECHConfig 和匹配的 X25519 私钥。更新证书时保留 ECH 密钥。客户端用 `ClientTlsConfig::ech_config_list` 设置二进制 ECHConfigList。

启用后，服务器必须接受 ECH，客户端才会交付连接。若遭拒绝，请检查密钥和配置是否匹配。客户端不会自动采用服务器返回的重试配置。证书验证仍独立生效。[Quinn 不支持该选项](src/quinn/tls.rs)。
