#!/usr/bin/env python3
"""
Proxy Traffic Hunter - Network Traffic Analysis Tool
捕获代理软件前后的网络流量进行对比分析
"""

import argparse
import os
import sys
import time
import logging

from datetime import datetime

from urllib.parse import urlparse
from webdriver_manager.firefox import GeckoDriverManager
import requests


from selenium import webdriver
from selenium.webdriver.firefox.options import Options as FirefoxOptions
from selenium.webdriver.firefox.service import Service as FirefoxService
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import TimeoutException, WebDriverException


class CaptureClient:
    def __init__(self, server_url):
        self.server_url = server_url.rstrip('/')

    def start_capture(self, file_name, ports, interface='ens33', timeout=10):
        """启动抓包"""
        url = f"{self.server_url}/start_capture"
        data = {
            'file_name': file_name,
            'ports': ports,
            'interface': interface,
            'timeout': timeout
        }

        try:
            response = requests.post(url, json=data, timeout=30)
            return response.json()
        except requests.RequestException as e:
            return {'success': False, 'message': f'Request failed: {str(e)}'}

    def stop_capture(self, task_id):
        """停止抓包"""
        url = f"{self.server_url}/stop_capture"
        data = {'task_id': task_id}

        try:
            response = requests.post(url, json=data, timeout=30)
            return response.json()
        except requests.RequestException as e:
            return {'success': False, 'message': f'Request failed: {str(e)}'}

    def get_status(self, task_id):
        """获取抓包状态"""
        url = f"{self.server_url}/status/{task_id}"

        try:
            response = requests.get(url, timeout=10)
            return response.json()
        except requests.RequestException as e:
            return {'success': False, 'message': f'Request failed: {str(e)}'}


class WebDriverManager:
    """WebDriver自动管理类"""
    @staticmethod
    def download_geckodriver(download_dir="./drivers"):
        """
        使用 webdriver-manager 自动下载 GeckoDriver 并返回路径
        """
        driver_path = GeckoDriverManager(path=download_dir).install()
        os.makedirs(download_dir, exist_ok=True)
        logging.info(f"GeckoDriver downloaded and ready at: {driver_path}")
        return driver_path

class ProxyTrafficHunter:
    """代理流量猎手主类"""

    def __init__(self, args):
        self.args = args
        self.setup_logging()
        self.setup_directories()
        self.driver = None
        self.client = CaptureClient(f"http://192.168.148.132:5000")

    def setup_logging(self):
        """设置日志系统"""
        log_format = '%(asctime)s - %(levelname)s - %(message)s'
        log_level = logging.DEBUG if self.args.verbose else logging.INFO

        # 创建日志目录
        os.makedirs('logs', exist_ok=True)
        log_file = f"logs/traffic_hunter_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"

        logging.basicConfig(
            level=log_level,
            format=log_format,
            handlers=[
                logging.FileHandler(log_file, encoding='utf-8'),
                logging.StreamHandler(sys.stdout)
            ]
        )

        logging.info("=== Proxy Traffic Hunter Started ===")
        logging.info(f"Log file: {log_file}")

    def setup_directories(self):
        """创建输出目录结构"""
        os.makedirs(self.args.output_dir, exist_ok=True)
        logging.info(f"Output directory: {self.args.output_dir}")

    def load_websites(self):
        """加载网站列表"""
        try:
            with open(self.args.website_list, 'r', encoding='utf-8') as f:
                websites = [line.strip() for line in f if line.strip() and not line.startswith('#')]
            logging.info(f"Loaded {len(websites)} websites from {self.args.website_list}")
            return websites
        except Exception as e:
            logging.error(f"Failed to load websites: {e}")
            return []

    def setup_webdriver(self):
        """设置WebDriver"""
        driver_path = self.args.driver_path

        # 如果没有提供驱动路径，尝试自动下载
        if not driver_path:
            logging.info("No WebDriver path provided, attempting to download...")
            driver_path = WebDriverManager.download_geckodriver()
            if not driver_path:
                raise Exception("Failed to download WebDriver")

        # 验证驱动文件存在
        if not os.path.exists(driver_path):
            raise Exception(f"WebDriver not found: {driver_path}")
        
        # 设置Firefox选项
        options = FirefoxOptions()
        # --- 核心运行参数 ---
        options.add_argument('--headless')
        options.add_argument('--no-sandbox')
        options.add_argument('--disable-dev-shm-usage')
        options.add_argument('--disable-gpu')
        options.add_argument('--window-size=1920,1080')

        # --- 关键：启用私密（无痕）浏览模式 ---
        # 这确保了不会保存历史记录、Cookie 或缓存到磁盘。
        options.set_preference("browser.privatebrowsing.autostart", True)

        # --- 关键：强制禁用所有形式的缓存 ---
        # 双重保险，确保资源总是从服务器重新加载。
        options.set_preference("browser.cache.disk.enable", False)
        options.set_preference("browser.cache.memory.enable", False)
        options.set_preference("browser.cache.offline.enable", False)
        options.set_preference("network.http.use-cache", False)

        # --- 浏览器启动与主页设置 ---
        options.set_preference("browser.startup.page", 1)
        options.set_preference("browser.startup.homepage", "about:blank")
        options.set_preference("startup.homepage_welcome_url", "about:blank")
        options.set_preference("startup.homepage_welcome_url.additional", "about:blank")

        # --- 禁用遥测、数据报告和崩溃报告 ---
        options.set_preference("toolkit.telemetry.enabled", False)
        options.set_preference("toolkit.telemetry.unified", False)
        options.set_preference("toolkit.telemetry.server", "data:application/json,{}")
        options.set_preference("datareporting.healthreport.uploadEnabled", False)
        options.set_preference("datareporting.policy.dataSubmissionEnabled", False)

        # --- 禁用浏览器更新、安全检查和远程设置 ---
        options.set_preference("app.update.auto", False)
        options.set_preference("app.update.enabled", False)
        options.set_preference("app.update.checkInstallTime", False)
        options.set_preference("app.update.service.enabled", False)
        options.set_preference("app.normandy.api_url", "")
        options.set_preference("browser.safebrowsing.enabled", False)
        options.set_preference("browser.safebrowsing.phishing.enabled", False)
        options.set_preference("browser.safebrowsing.malware.enabled", False)
        options.set_preference("browser.safebrowsing.downloads.enabled", False)
        options.set_preference("browser.safebrowsing.downloads.remote.enabled", False)
        options.set_preference("security.remote_settings.crlite_filters.enabled", False)
        options.set_preference("security.remote_settings.intermediates.enabled", False)
        options.set_preference("security.remote_settings.OneCRL.enabled", False)
        options.set_preference("security.remote_settings.addons.enabled", False)
        options.set_preference("security.remote_settings.pinning.enabled", False)
        options.set_preference("security.remote_settings.features.enabled", False)
        options.set_preference("services.settings.server", "")

        # --- 禁用网络连接相关的“智能”功能和预加载 ---
        options.set_preference("network.prefetch-next", False)
        options.set_preference("network.dns.disablePrefetch", True)
        options.set_preference("network.predictor.enabled", False)
        options.set_preference("network.http.speculative-parallel-limit", 0)
        options.set_preference("network.captive-portal-service.enabled", False)
        options.set_preference("network.connectivity-service.enabled", False)
        options.set_preference("browser.fixup.alternate.enabled", False)  # 禁用自动修正 URL

        # --- 禁用 Firefox 集成服务 (Pocket, 新标签页推荐等) ---
        options.set_preference("extensions.pocket.enabled", False)
        options.set_preference("extensions.pocket.api", "")
        options.set_preference("browser.newtabpage.activity-stream.feeds.section.topstories", False)
        options.set_preference("browser.newtabpage.activity-stream.feeds.topsites", False)
        options.set_preference("browser.newtabpage.activity-stream.feeds.system.topsites", False)
        options.set_preference("browser.selfsupport.url", "")
        options.set_preference("browser.aboutHomeSnippets.updateUrl", "")

        # --- 禁用附加组件相关的更新和阻止列表 ---
        options.set_preference("extensions.update.enabled", False)
        options.set_preference("extensions.blocklist.enabled", False)

        # --- 禁用搜索建议 ---
        options.set_preference("browser.search.suggest.enabled", False)
        options.set_preference("keyword.enabled", False)  # 禁用地址栏关键字搜索

        # --- 禁用证书验证相关的网络请求 (OCSP, CRL) ---
        # 这会减少启动和页面加载时的背景请求，但在某些情况下可能存在安全风险。
        options.set_preference("security.OCSP.enabled", 0)
        options.set_preference("security.OCSP.require", False)
        options.set_preference("security.cert_pinning.process_headers", False)
        options.set_preference("security.crlite_mode", 0)
        options.set_preference("security.ssl.enable_ocsp_stapling", False)
        options.set_preference("security.ssl.enable_ocsp_must_staple", False)
        options.set_preference("security.ssl.enable_post_handshake_auth", False)
        options.set_preference("security.content.signature.root_hash", "")

        # --- 可选：完全跳过证书错误（仅在受信任的测试环境中使用！）---
        options.set_preference("accept_insecure_certs", True)

        # 设置代理
        if self.args.proxy_host and self.args.proxy_port:
            options.add_argument(f'--proxy-server=http://{self.args.proxy_host}:{self.args.proxy_port}')
            logging.info(f"Using proxy: {self.args.proxy_host}:{self.args.proxy_port}")

        service = FirefoxService(executable_path=driver_path)
        self.driver = webdriver.Firefox(service=service, options=options)
        self.driver.set_page_load_timeout(self.args.page_timeout)

        logging.info("WebDriver initialized successfully")

    def get_website_name(self, url):
        """从URL提取网站名称"""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc or parsed.path
            # 移除www前缀和特殊字符
            domain = domain.replace('www.', '').replace(':', '_').replace('/', '_')
            return domain
        except:
            return url.replace('/', '_').replace(':', '_')

    def create_output_paths(self, website_name, visit_num):

        """创建输出路径"""
        base_file = f'{website_name}-{visit_num}'


        paths = {
            'pcap_path': base_file,
            'screenshot': os.path.join('screenshot',f"{base_file}.png")
        }
        os.makedirs(os.path.dirname(paths['screenshot']), exist_ok=True)


        return paths

    def visit_website(self, url, paths):
        """
        访问网站并截图，确保总访问时长固定为 visit_duration。
        """
        try:
            total_duration = self.args.visit_duration
            logging.info(f"Visiting {url} for a total controlled duration of {total_duration}s.")
            start_time = time.time()

            # 1. 导航到网站 (这一步受 page_timeout 控制)
            self.driver.get(url)

            # 2. 智能等待：确认页面核心元素已加载
            #    我们仍然执行这一步，以避免在空白或错误页面上浪费时间。
            #    等待的超时时间仍然使用总时长，如果页面在此时间内无法加载，则视为失败。
            logging.info(f"Waiting for key page element to become visible (max: {total_duration}s)...")
            wait = WebDriverWait(self.driver, total_duration)
            key_element_selector = (By.TAG_NAME, 'footer')  # 仍以 footer 为例

            wait.until(EC.visibility_of_element_located(key_element_selector))

            # 3. 计算剩余时间并等待
            time_after_load = time.time()
            elapsed_time = time_after_load - start_time
            logging.info(f"Key element appeared in {elapsed_time:.2f} seconds.")

            remaining_duration = total_duration - elapsed_time

            if remaining_duration > 0:
                logging.info(f"Waiting for an additional {remaining_duration:.2f}s to meet the target duration.")
                time.sleep(remaining_duration)
            else:
                # 如果加载时间已经超过或等于目标时长，就不再额外等待
                logging.info("Page load time exceeded target duration. Proceeding immediately.")

            # 4. 在总时长结束后进行截图
            self.driver.save_screenshot(paths['screenshot'])
            logging.info(f"Screenshot saved after controlled duration: {paths['screenshot']}")

            final_elapsed_time = time.time() - start_time
            logging.info(f"Total controlled interaction time was {final_elapsed_time:.2f}s.")

            return True

        except TimeoutException:
            # 这个异常现在意味着：在指定的 total_duration 内，页面的关键元素都未能出现
            logging.warning(f"Timeout: Key element did not appear within {self.args.visit_duration}s for {url}.")
            timeout_screenshot_path = paths['screenshot'].replace('.png', '_timeout.png')
            self.driver.save_screenshot(timeout_screenshot_path)
            logging.info(f"Timeout screenshot saved for debugging: {timeout_screenshot_path}")
            return False
        except WebDriverException as e:
            logging.error(f"WebDriver error for {url}: {e}")
            return False
        except Exception as e:
            logging.error(f"Unexpected error visiting {url}: {e}")
            return False


    def capture_traffic_for_website(self, url, visit_num):
        """为单个网站捕获流量"""
        website_name = self.get_website_name(url)
        paths = self.create_output_paths(website_name, visit_num)

        logging.info(f"=== Processing {website_name} (Visit {visit_num}) ===")

        try:
            logging.info(paths['pcap_path'])
            # 启动抓包
            result = self.client.start_capture(
                file_name=paths['pcap_path'],
                ports=[self.args.http_port, self.args.encrypted_port],
                interface=self.args.interface,
                timeout=self.args.visit_duration + self.args.capture_duration
            )
            logging.info(f"{result}")
            if result['success']:
                task_id = result['task_id']
                logging.info("Captures started. Visiting website...")
                # 访问网站
                success = self.visit_website(url, paths)
                # 等待额外的捕获时间
                logging.info(f"Waiting for extra capture duration: {self.args.capture_duration}s")
                time.sleep(self.args.capture_duration)
                # 获取抓包程序的状态
                status = self.client.get_status(task_id)
                # 仍然在运行
                if status['success']:
                    # 终止抓包
                    stop_result = self.client.stop_capture(id)
                    logging.info(f"Capture stopped: {stop_result['message']}")
                if success:
                    logging.info(f"Successfully processed {website_name} (Visit {visit_num})")

        except Exception as e:
            logging.error(f"Error processing {website_name}: {e}", exc_info=True)

    def run(self):
        """运行主程序"""
        try:
            # 加载网站列表
            websites = self.load_websites()
            if not websites:
                logging.error("No websites to process")
                return

            # 设置WebDriver
            self.setup_webdriver()

            # 处理每个网站
            total_tasks = len(websites) * self.args.visits
            current_task = 0
            for website in websites:
                for visit_num in range(1, self.args.visits + 1):
                    current_task += 1
                    logging.info(f"Progress: {current_task}/{total_tasks}")
                    try:
                        # --- 关键修改：在循环内创建和销毁 WebDriver ---
                        logging.info("Setting up new WebDriver session for this visit...")
                        self.setup_webdriver()  # 为本次访问启动一个全新的浏览器
                        self.capture_traffic_for_website(website, visit_num)

                    finally:
                        # 确保无论成功与否，都关闭当前的 WebDriver
                        self.cleanup()
                        logging.info("WebDriver session closed.")

                    # 访问间隔
                    if current_task < total_tasks:
                        time.sleep(self.args.interval)

            logging.info("=== All tasks completed successfully ===")

        except KeyboardInterrupt:
            logging.info("Program interrupted by user")
        except Exception as e:
            logging.error(f"Program error: {e}")
        finally:
            self.cleanup()

    def cleanup(self):
        """清理资源"""
        if self.driver:
            try:
                self.driver.quit()
                logging.info("WebDriver closed")
            except Exception as e:
                # 记录下关闭时可能发生的错误，但程序可以继续
                logging.warning(f"Error while quitting WebDriver: {e}")
            finally:
                # 无论成功关闭还是发生异常，都将 self.driver 置为 None
                self.driver = None


def main():
    parser = argparse.ArgumentParser(
        description="Proxy Traffic Hunter - 代理流量分析工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例用法:
  python proxy_traffic_hunter.py \\
    --website-list websites.txt \\
    --tshark-path /usr/bin/tshark \\
    --local-port 9090 \\
    --remote-port 5200 \\
    --visits 3 \\
    --visit-duration 10 \\
    --capture-duration 5
        """
    )

    # 必需参数
    parser.add_argument('--website-list', default='1.txt',
                        help='网站列表文件路径 (如: websites.txt)')
    parser.add_argument('--http-port', type=int, default=8888,
                        help='未加密的原始http流量过滤端口 (如: 9090)')
    parser.add_argument('--encrypted-port', type=int, default=45237,
                        help='vmess加密后的流量过滤端口 (如: 5200)')

    # 可选参数
    parser.add_argument('--driver-path', default='/home/mijiu/.wdm/drivers/geckodriver/linux64/v0.36.0/geckodriver',
                        help='Firefox WebDriver路径 (如不提供将自动下载)')
    parser.add_argument('--interface', default='ens33',
                        help='网卡接口名称 (默认: ens33)')
    parser.add_argument('--output-dir', default='output',
                        help='输出目录 (默认: output)')
    parser.add_argument('--visits', type=int, default=1,
                        help='每个网站访问次数 (默认: 1)')
    parser.add_argument('--visit-duration', type=int, default=10,
                        help='网站访问时长(秒) (默认: 10)')
    parser.add_argument('--capture-duration', type=int, default=2,
                        help='额外流量捕获时长(秒) (默认: 5)')
    parser.add_argument('--interval', type=int, default=1,
                        help='访问间隔时间(秒) (默认: 2)')
    parser.add_argument('--page-timeout', type=int, default=12,
                        help='页面加载超时时间(秒) (默认: 30)')
    parser.add_argument('--proxy-host', default='127.0.0.1',
                        help='代理主机地址 (可选)')
    parser.add_argument('--proxy-port', type=int, default=10809,
                        help='代理端口 (可选)')
    parser.add_argument('--verbose', '-v', action='store_true',
                        help='详细日志输出')

    args = parser.parse_args()

    # 参数验证
    if not os.path.exists(args.website_list):
        print(f"错误: 网站列表文件不存在: {args.website_list}")
        sys.exit(1)


    # 创建并运行程序
    hunter = ProxyTrafficHunter(args)
    hunter.run()


if __name__ == "__main__":
    main()