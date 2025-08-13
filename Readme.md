使用代理来捕获纯净的网站流量和加密代理后的流量

准备：
一台客户端，两台代理服务器
代理服务器采用3x-ui面板搭建。

代理服务器A提供http转发，另一台代理服务器B提供vmess加密。

在客户端配置代理（config.json）运行网页访问脚本（proxy_traffic_hunter.py,website.txt），
在代理服务器A端捕获流量(运行server.py)