from flask import Flask, request, jsonify
import subprocess
import threading
import time
import uuid
import os
import signal

app = Flask(__name__)


class CaptureManager:
    def __init__(self):
        self.active_captures = {}  # {task_id: {'processes': [], 'timer': timer_obj}}

    def start_capture(self, file_name, ports, interface='ens33', timeout=10):
        task_id = str(uuid.uuid4())
        processes = []

        try:
            # 为每个端口启动dumpcap进程
            for idx, port in enumerate(ports):
                # 假定第一个端口为http流量，第二个端口为vmess流量
                if idx == 0:
                    # TODO：改为绝对路径，不然可能出错
                    output_file = f"./pcapng/{file_name}-http.pcapng"
                else:
                    output_file = f"./pcapng/{file_name}-vmess.pcapng"
                cmd = [
                    'dumpcap',
                    '-i', interface,
                    '-f', f'port {port}',
                    '-w', output_file,
                    '-q'  # 静默模式
                ]

                process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                processes.append({'process': process, 'port': port, 'file': output_file})

            # 设置超时自动停止
            timer = threading.Timer(timeout, self._stop_capture_internal, [task_id])
            timer.start()

            self.active_captures[task_id] = {
                'processes': processes,
                'timer': timer,
                'start_time': time.time()
            }

            return task_id, True, "Capture started successfully"

        except Exception as e:
            # 清理已启动的进程
            for proc_info in processes:
                try:
                    proc_info['process'].terminate()
                except:
                    pass
            return None, False, f"Failed to start capture: {str(e)}"

    def stop_capture(self, task_id):
        return self._stop_capture_internal(task_id)

    def _stop_capture_internal(self, task_id):
        if task_id not in self.active_captures:
            return False, "Task not found"

        capture_info = self.active_captures[task_id]

        # 停止定时器
        if capture_info['timer'].is_alive():
            capture_info['timer'].cancel()

        # 终止所有dumpcap进程
        stopped_files = []
        for proc_info in capture_info['processes']:
            try:
                process = proc_info['process']
                process.terminate()
                process.wait(timeout=5)  # 等待进程正常退出
                stopped_files.append(proc_info['file'])
            except subprocess.TimeoutExpired:
                # 强制杀死进程
                process.kill()
                stopped_files.append(proc_info['file'])
            except Exception as e:
                print(f"Error stopping process for port {proc_info['port']}: {e}")

        # 清理任务记录
        del self.active_captures[task_id]

        return True, f"Capture stopped. Files: {stopped_files}"

    def get_status(self, task_id):
        if task_id not in self.active_captures:
            return False, "Task not found"

        capture_info = self.active_captures[task_id]
        running_time = time.time() - capture_info['start_time']

        return True, {
            'task_id': task_id,
            'running_time': running_time,
            'processes_count': len(capture_info['processes'])
        }


# 全局捕获管理器
capture_manager = CaptureManager()


@app.route('/start_capture', methods=['POST'])
def start_capture():
    data = request.json
    file_name = data.get('file_name')
    ports = data.get('ports', [])
    interface = data.get('interface', 'ens33')
    timeout = data.get('timeout', 10)

    if not file_name or not ports:
        return jsonify({'success': False, 'message': 'file_name and ports are required'}), 400

    task_id, success, message = capture_manager.start_capture(file_name, ports, interface, timeout)

    if success:
        return jsonify({'success': True, 'task_id': task_id, 'message': message})
    else:
        return jsonify({'success': False, 'message': message}), 500


@app.route('/stop_capture', methods=['POST'])
def stop_capture():
    data = request.json
    task_id = data.get('task_id')

    if not task_id:
        return jsonify({'success': False, 'message': 'task_id is required'}), 400

    success, message = capture_manager.stop_capture(task_id)

    if success:
        return jsonify({'success': True, 'message': message})
    else:
        return jsonify({'success': False, 'message': message}), 404


@app.route('/status/<task_id>', methods=['GET'])
def get_status(task_id):
    success, result = capture_manager.get_status(task_id)

    if success:
        return jsonify({'success': True, 'data': result})
    else:
        return jsonify({'success': False, 'message': result}), 404


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)