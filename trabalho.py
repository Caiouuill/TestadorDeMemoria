

from __future__ import annotations

import multiprocessing as mp
import json
import os
import queue
import random
import subprocess
import sys
import time
import ctypes
from datetime import datetime
from collections import deque
import tkinter as tk
from tkinter import messagebox, ttk


PAGE_SIZE = 4096
CHUNK_SIZE = 16 * 1024 * 1024
GIB = 1024**3
TEST_CHUNK_SIZE = 1024 * 1024
TEST_PATTERNS = (
    "00", "FF", "AA", "55", "walk1", "walk0", "address", "random", "hammer"
)


def memory_info() -> tuple[int, int]:
    if sys.platform == "win32":
        import ctypes

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = MEMORYSTATUSEX()
        status.dwLength = ctypes.sizeof(status)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            raise OSError("Não foi possível consultar a memória do Windows.")
        return int(status.ullTotalPhys), int(status.ullAvailPhys)

    if hasattr(os, "sysconf"):
        page_size = os.sysconf("SC_PAGE_SIZE")
        total = page_size * os.sysconf("SC_PHYS_PAGES")
        available = page_size * os.sysconf("SC_AVPHYS_PAGES")
        return int(total), int(available)

    raise OSError("Esta plataforma não oferece consulta de memória suportada.")


def memory_worker(target_bytes: int, stop_event, status_queue) -> None:
    """Aloca a área escolhida e verifica todos os seus bytes com vários padrões."""
    blocks: list[bytearray] = []
    allocated = 0
    try:
        while allocated < target_bytes and not stop_event.is_set():
            size = min(CHUNK_SIZE, target_bytes - allocated)
            block = bytearray(size)
            # Toca todas as páginas para que a RAM seja efetivamente comprometida.
            for offset in range(0, size, PAGE_SIZE):
                block[offset] = 0
            blocks.append(block)
            allocated += size
            status_queue.put(("alloc", allocated, target_bytes))

        if stop_event.is_set():
            return

        status_queue.put(("ready", allocated))
        pass_number = 0
        while not stop_event.is_set():
            for pattern_name in TEST_PATTERNS:
                if stop_event.is_set():
                    return
                status_queue.put(("pattern", f"Passagem {pass_number + 1}: {pattern_name}"))
                if pattern_name == "hammer":
                    hammer_approximation(blocks, stop_event, status_queue)
                else:
                    run_memory_pattern(blocks, pattern_name, stop_event, status_queue)
                pass_number += 1
    except MemoryError:
        status_queue.put(("error", "Memória insuficiente para concluir a alocação."))
    except Exception as exc:
        status_queue.put(("error", str(exc)))


def run_memory_pattern(blocks: list[bytearray], name: str, stop_event, status_queue) -> None:
    """Preenche toda a área com um padrão e depois confere toda a área."""
    descriptors = []
    relative_base = 0
    for block in blocks:
        virtual_base = ctypes.addressof(ctypes.c_char.from_buffer(block))
        descriptors.append((block, relative_base, virtual_base))
        relative_base += len(block)

    total_bytes = sum(map(len, blocks))
    report_step = 64 * 1024 * 1024

    # Fase de escrita: o padrão é escrito em toda a memória antes da verificação.
    status_queue.put(("phase", f"{name}: gravando", total_bytes))
    processed = 0
    last_report = 0
    for block, relative_base, virtual_base in descriptors:
        view = memoryview(block)
        for offset in range(0, len(block), TEST_CHUNK_SIZE):
            if stop_event.is_set():
                return
            length = min(TEST_CHUNK_SIZE, len(block) - offset)
            expected = make_pattern(name, relative_base + offset, virtual_base + offset, length)
            view[offset:offset + length] = expected
            processed += length
            if processed - last_report >= report_step or processed == total_bytes:
                status_queue.put(("progress", processed, total_bytes))
                last_report = processed
        status_queue.put(("range", "Escrita concluída", virtual_base, virtual_base + len(block) - 1))

    # Fase de leitura: compara cada byte da área inteira com o conteúdo esperado.
    status_queue.put(("phase", f"{name}: verificando leitura", total_bytes))
    processed = 0
    last_report = 0
    for block, relative_base, virtual_base in descriptors:
        view = memoryview(block)
        for offset in range(0, len(block), TEST_CHUNK_SIZE):
            if stop_event.is_set():
                return
            length = min(TEST_CHUNK_SIZE, len(block) - offset)
            expected = make_pattern(name, relative_base + offset, virtual_base + offset, length)
            actual = view[offset:offset + length]
            if actual != expected:
                mismatch = next(i for i, (got, want) in enumerate(zip(actual, expected)) if got != want)
                raise RuntimeError(
                    f"Falha no padrão {name}, endereço virtual/relativo "
                    f"0x{virtual_base + offset + mismatch:X}: esperado "
                    f"0x{expected[mismatch]:02X}, lido 0x{actual[mismatch]:02X}."
                )
            processed += length
            if processed - last_report >= report_step or processed == total_bytes:
                status_queue.put(("progress", processed, total_bytes))
                last_report = processed
        status_queue.put(("range", "Leitura verificada", virtual_base, virtual_base + len(block) - 1))


def make_pattern(name: str, relative_start: int, virtual_start: int, length: int) -> bytes:
    """Gera os bytes esperados para um trecho da área de teste."""
    if name in ("00", "FF", "AA", "55"):
        return bytes.fromhex(name) * length
    if name == "walk1":
        return bytes(1 << ((relative_start + i) % 8) for i in range(length))
    if name == "walk0":
        return bytes(0xFF ^ (1 << ((relative_start + i) % 8)) for i in range(length))
    if name == "address":
        return bytes(((virtual_start + i) ^ ((virtual_start + i) >> 8) ^ ((virtual_start + i) >> 16)) & 0xFF for i in range(length))
    if name == "random":
        return random.Random(0x86_2026 + relative_start).randbytes(length)
    raise ValueError(f"Padrão desconhecido: {name}")


def hammer_approximation(blocks: list[bytearray], stop_event, status_queue) -> None:
    """Aproxima acessos alternados; não controla linhas físicas nem limpa caches."""
    aggressors = []
    victims = []
    stride = 8192
    for block in blocks:
        if len(block) < stride * 2:
            continue
        for base in range(0, len(block) - stride, stride * 256):
            left = base
            right = base + stride
            victim = base + stride // 2
            block[left] = 0xA5
            block[right] = 0x5A
            aggressors.append((block, left, right))
            victims.append((block, victim, block[victim]))
            if len(aggressors) >= 16:
                break
        if len(aggressors) >= 16:
            break

    if not aggressors:
        return
    # Número limitado para manter o aplicativo responsivo; não equivale a Row Hammer real.
    status_queue.put(("phase", "hammer aproximado: acessos alternados", 500_000))
    for block, left, right in aggressors:
        base = ctypes.addressof(ctypes.c_char.from_buffer(block))
        status_queue.put(("range", "Hammer: par alternado", base + left, base + right))
    for iteration in range(500_000):
        if stop_event.is_set():
            return
        for block, left, right in aggressors:
            _ = block[left]
            _ = block[right]
        if (iteration + 1) % 10_000 == 0:
            status_queue.put(("progress", iteration + 1, 500_000))

    for block, offset, expected in victims:
        if block[offset] != expected:
            raise RuntimeError(f"Bit alterado durante acessos alternados, deslocamento 0x{offset:X}.")


class MemoryStressApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Estressador de memória RAM")
        self.root.minsize(760, 700)
        self.ctx = mp.get_context("spawn")
        self.processes: list[mp.Process] = []
        self.stop_event = None
        self.status_queue = None
        self.running = False
        self.stopping = False
        self.timer_started_at: float | None = None
        self.timer_after_id = None
        self.memory_samples: deque[tuple[float, int, int]] = deque(maxlen=60)
        self.module_inventory: dict[str, dict] = {}

        outer = ttk.Frame(root, padding=16)
        outer.pack(fill="both", expand=True)

        ttk.Label(outer, text="Estressador de memória RAM", font=("Segoe UI", 16, "bold")).pack(anchor="w")
        ttk.Label(
            outer,
            text=(
                "Defina a porcentagem da RAM livre que será testada. O programa escreve e "
                "confere padrões de dados em toda a área alocada. Os módulos abaixo são "
                "informações do firmware; o Windows não permite direcionar o teste a um DIMM específico."
            ),
            wraplength=550,
        ).pack(anchor="w", pady=(5, 10))

        self.memory_label = ttk.Label(outer, text="Consultando memória...")
        self.memory_label.pack(anchor="w", pady=(0, 10))

        ttk.Label(outer, text="Uso da memória RAM (atualiza a cada 3 segundos)").pack(anchor="w")
        self.memory_chart = tk.Canvas(
            outer,
            height=125,
            background="white",
            highlightthickness=1,
            highlightbackground="#b8c2cc",
        )
        self.memory_chart.pack(fill="x", pady=(4, 8))
        self.memory_chart.bind("<Configure>", lambda _event: self.draw_memory_chart())

        ttk.Label(outer, text="Módulos detectados — clique na caixa para incluir ou excluir").pack(anchor="w", pady=(6, 0))
        module_frame = ttk.Frame(outer)
        module_frame.pack(fill="x", pady=(4, 4))
        self.module_table = ttk.Treeview(
            module_frame,
            columns=("enabled", "slot", "capacity", "speed", "manufacturer"),
            show="headings",
            height=3,
        )
        for column, title, width in (
            ("enabled", "Teste", 55),
            ("slot", "Slot", 110),
            ("capacity", "Capacidade", 100),
            ("speed", "Velocidade", 100),
            ("manufacturer", "Fabricante / peça", 260),
        ):
            self.module_table.heading(column, text=title)
            self.module_table.column(column, width=width, anchor="w")
        module_scroll = ttk.Scrollbar(module_frame, orient="vertical", command=self.module_table.yview)
        self.module_table.configure(yscrollcommand=module_scroll.set)
        self.module_table.pack(side="left", fill="x", expand=True)
        module_scroll.pack(side="right", fill="y")
        self.module_table.bind("<Button-1>", self.toggle_module_from_click)
        ttk.Label(
            outer,
            text=(
                "Os módulos marcados limitam a capacidade solicitada. O Windows ainda escolhe "
                "em quais DIMMs ficam as páginas; isso não isola fisicamente um módulo."
            ),
            wraplength=720,
        ).pack(anchor="w")

        allocation_frame = ttk.Frame(outer)
        allocation_frame.pack(fill="x", pady=8)
        self.allocation_mode = tk.StringVar(value="percent")
        self.percent_radio = ttk.Radiobutton(
            allocation_frame,
            text="Percentual do limite disponível",
            variable=self.allocation_mode,
            value="percent",
            command=self.update_allocation_fields,
        )
        self.percent_radio.pack(side="left")
        self.percent_var = tk.StringVar(value="100")
        self.percent_input = ttk.Spinbox(
            allocation_frame,
            from_=1,
            to=100,
            textvariable=self.percent_var,
            width=8,
        )
        self.percent_input.pack(side="left", padx=(4, 12))
        ttk.Label(allocation_frame, text="%").pack(side="left", padx=(0, 12))
        self.amount_radio = ttk.Radiobutton(
            allocation_frame,
            text="Quantidade fixa",
            variable=self.allocation_mode,
            value="amount",
            command=self.update_allocation_fields,
        )
        self.amount_radio.pack(side="left")
        self.amount_var = tk.StringVar(value="1")
        self.amount_input = ttk.Spinbox(
            allocation_frame,
            from_=0.016,
            to=1024,
            increment=0.5,
            textvariable=self.amount_var,
            width=9,
            state="disabled",
        )
        self.amount_input.pack(side="left", padx=(4, 0))
        ttk.Label(allocation_frame, text="GiB").pack(side="left", padx=(4, 0))

        self.phase_label = ttk.Label(outer, text="Etapa: aguardando início")
        self.phase_label.pack(anchor="w", pady=(6, 0))
        self.progress = ttk.Progressbar(outer, mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=(3, 2))
        self.progress_detail = ttk.Label(outer, text="")
        self.progress_detail.pack(anchor="w")

        details_frame = ttk.Frame(outer)
        details_frame.pack(fill="both", expand=True, pady=(7, 5))
        address_panel = ttk.Frame(details_frame)
        address_panel.pack(side="left", fill="both", expand=True, padx=(0, 6))
        log_panel = ttk.Frame(details_frame)
        log_panel.pack(side="left", fill="both", expand=True, padx=(6, 0))

        ttk.Label(
            address_panel,
            text=(
                "Endereços virtuais do processo de teste (leitura/escrita mostram faixas completas; "
                "hammer mostra os dois pontos alternados)"
            ),
        ).pack(anchor="w", pady=(7, 0))
        address_frame = ttk.Frame(address_panel)
        address_frame.pack(fill="both", expand=True, pady=(3, 5))
        self.address_table = ttk.Treeview(
            address_frame,
            columns=("time", "operation", "start", "end"),
            show="headings",
            height=5,
        )
        self.address_table.heading("time", text="Hora")
        self.address_table.heading("operation", text="Operação")
        self.address_table.heading("start", text="Endereço inicial")
        self.address_table.heading("end", text="Endereço final")
        self.address_table.column("time", width=65, anchor="w", stretch=False)
        self.address_table.column("operation", width=105, anchor="w", stretch=False)
        self.address_table.column("start", width=145, anchor="w", stretch=False)
        self.address_table.column("end", width=145, anchor="w", stretch=False)
        address_scroll = ttk.Scrollbar(address_frame, orient="vertical", command=self.address_table.yview)
        self.address_table.configure(yscrollcommand=address_scroll.set)
        self.address_table.pack(side="left", fill="both", expand=True)
        address_scroll.pack(side="right", fill="y")

        ttk.Label(log_panel, text="Registro do teste").pack(anchor="w", pady=(7, 0))
        self.event_log = tk.Text(log_panel, height=5, state="disabled", wrap="word")
        self.event_log.pack(fill="both", expand=True, pady=(3, 5))

        actions = ttk.Frame(outer)
        actions.pack(fill="x", pady=(8, 4))
        self.start_button = ttk.Button(actions, text="Iniciar teste", command=self.start)
        self.start_button.pack(side="left")
        self.stop_button = ttk.Button(actions, text="Parar teste", command=self.stop, state="disabled")
        self.stop_button.pack(side="left", padx=(8, 0))
        self.status_label = ttk.Label(actions, text="Pronto.", wraplength=550)
        self.status_label.pack(side="left", fill="x", expand=True, padx=(12, 0), anchor="w")
        self.timer_label = ttk.Label(actions, text="Tempo: 00:00:00", anchor="e")
        self.timer_label.pack(side="right", padx=(12, 0))
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.after(100, self.load_module_inventory)
        self.refresh_memory()
        self.root.after(3000, self.update_memory_chart)

    def add_log(self, message: str) -> None:
        self.event_log.configure(state="normal")
        self.event_log.insert("1.0", f"{datetime.now():%H:%M:%S}  {message}\n")
        self.event_log.see("1.0")
        self.event_log.configure(state="disabled")

    @staticmethod
    def format_elapsed(seconds: float) -> str:
        elapsed = max(0, int(seconds))
        hours, remainder = divmod(elapsed, 3600)
        minutes, seconds = divmod(remainder, 60)
        return f"{hours:02}:{minutes:02}:{seconds:02}"

    def update_timer(self) -> None:
        if not self.running or self.timer_started_at is None:
            return
        elapsed = time.monotonic() - self.timer_started_at
        self.timer_label.configure(text=f"Tempo: {self.format_elapsed(elapsed)}")
        self.timer_after_id = self.root.after(1000, self.update_timer)

    def update_allocation_fields(self) -> None:
        if self.running:
            return
        percent_state = "normal" if self.allocation_mode.get() == "percent" else "disabled"
        amount_state = "normal" if self.allocation_mode.get() == "amount" else "disabled"
        self.percent_input.configure(state=percent_state)
        self.amount_input.configure(state=amount_state)

    def load_module_inventory(self) -> None:
        """Mostra os DIMMs reportados pelo firmware; não representa teste isolado."""
        if sys.platform != "win32":
            self.module_table.insert("", "end", values=("☑", "—", "—", "—", "Inventário Windows indisponível"))
            return
        ps_command = (
            "Get-CimInstance Win32_PhysicalMemory | "
            "Select-Object DeviceLocator, Capacity, Speed, Manufacturer, PartNumber | "
            "ConvertTo-Json -Compress"
        )
        try:
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-Command", ps_command],
                capture_output=True,
                text=True,
                timeout=8,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                check=True,
            )
            modules = json.loads(result.stdout) if result.stdout.strip() else []
            if isinstance(modules, dict):
                modules = [modules]
            for module in modules:
                capacity = int(module.get("Capacity") or 0)
                size = f"{capacity / GIB:.1f} GiB" if capacity else "Desconhecida"
                speed = f"{module.get('Speed')} MT/s" if module.get("Speed") else "Desconhecida"
                maker = " ".join(filter(None, (module.get("Manufacturer"), module.get("PartNumber")))) or "Desconhecido"
                iid = self.module_table.insert(
                    "", "end",
                    values=("☑", module.get("DeviceLocator") or "Slot desconhecido", size, speed, maker),
                )
                self.module_inventory[iid] = {"capacity": capacity, "selected": True}
            if not modules:
                self.module_table.insert("", "end", values=("—", "—", "—", "—", "Firmware não informou módulos"))
        except Exception as exc:
            self.module_table.insert("", "end", values=("—", "—", "—", "—", f"Inventário indisponível: {exc}"))

    def toggle_module_from_click(self, event) -> str | None:
        if self.running:
            return "break"
        row = self.module_table.identify_row(event.y)
        if row not in self.module_inventory:
            return None
        module = self.module_inventory[row]
        module["selected"] = not module["selected"]
        values = list(self.module_table.item(row, "values"))
        values[0] = "☑" if module["selected"] else "☐"
        self.module_table.item(row, values=values)
        chosen = sum(item["capacity"] for item in self.module_inventory.values() if item["selected"])
        self.add_log(f"Seleção de capacidade: {chosen / GIB:.2f} GiB marcada (não isola DIMMs fisicamente).")
        return "break"

    def refresh_memory(self) -> tuple[int, int] | None:
        try:
            total, available = memory_info()
            available = min(available, total)
            self.memory_samples.append((time.monotonic(), total, available))
            self.memory_label.configure(
                text=(
                    f"RAM total: {total / GIB:.1f} GiB | livre: {available / GIB:.1f} GiB | "
                    f"disponível para o teste: até {available / GIB:.1f} GiB"
                )
            )
            return total, available
        except (OSError, ValueError) as exc:
            self.memory_label.configure(text=f"Não foi possível consultar a RAM: {exc}")
            return None

    def update_memory_chart(self) -> None:
        if not self.root.winfo_exists():
            return
        self.refresh_memory()
        self.draw_memory_chart()
        self.root.after(3000, self.update_memory_chart)

    def draw_memory_chart(self) -> None:
        canvas = self.memory_chart
        canvas.delete("all")
        width = max(canvas.winfo_width(), 300)
        height = max(canvas.winfo_height(), 150)
        left, right, top, bottom = 52, width - 16, 20, height - 34
        if right <= left or bottom <= top:
            return

        samples = list(self.memory_samples)
        if not samples:
            canvas.create_text(width / 2, height / 2, text="Aguardando dados de memória...", fill="#52606d")
            return

        total = samples[-1][1]
        max_gib = max(total / GIB, 1)
        canvas.create_line(left, top, left, bottom, fill="#52606d")
        canvas.create_line(left, bottom, right, bottom, fill="#52606d")
        for fraction in (0, 0.5, 1):
            y = bottom - fraction * (bottom - top)
            canvas.create_line(left, y, right, y, fill="#e3e8ed")
            canvas.create_text(left - 8, y, text=f"{max_gib * fraction:.1f}", anchor="e", fill="#52606d")
        canvas.create_text(8, top, text="GiB", anchor="nw", fill="#52606d")

        start_time = samples[0][0]
        end_time = samples[-1][0]
        span = max(end_time - start_time, 1)

        def point(sample: tuple[float, int, int], used: bool) -> tuple[float, float]:
            elapsed = sample[0] - start_time
            x = left + (elapsed / span) * (right - left) if len(samples) > 1 else right
            value = sample[1] - sample[2] if used else sample[1]
            y = bottom - (value / GIB / max_gib) * (bottom - top)
            return x, y

        total_points = [point(sample, False) for sample in samples]
        used_points = [point(sample, True) for sample in samples]
        if len(total_points) > 1:
            canvas.create_line(*[coord for p in total_points for coord in p], fill="#7b8794", width=2)
            canvas.create_line(*[coord for p in used_points for coord in p], fill="#1677c8", width=2)
        else:
            for x, y in total_points:
                canvas.create_oval(x - 3, y - 3, x + 3, y + 3, fill="#7b8794", outline="")
            for x, y in used_points:
                canvas.create_oval(x - 3, y - 3, x + 3, y + 3, fill="#1677c8", outline="")

        used_gib = (samples[-1][1] - samples[-1][2]) / GIB
        total_gib = samples[-1][1] / GIB
        canvas.create_text(left + 8, top + 4, text=f"Em uso: {used_gib:.1f} GiB", anchor="nw", fill="#1677c8")
        canvas.create_text(right, top + 4, text=f"Total: {total_gib:.1f} GiB", anchor="ne", fill="#52606d")
        canvas.create_text(left, bottom + 18, text="mais antigo", anchor="w", fill="#52606d")
        canvas.create_text(right, bottom + 18, text="agora", anchor="e", fill="#52606d")

    def start(self) -> None:
        if self.running:
            return
        info = self.refresh_memory()
        if info is None:
            messagebox.showerror("Erro", "Não foi possível consultar a memória disponível.")
            return
        _, available = info
        if available < 16 * 1024 * 1024:
            messagebox.showerror("RAM insuficiente", "Não há memória livre suficiente para iniciar o teste.")
            return

        if self.module_inventory:
            selected_modules = [module for module in self.module_inventory.values() if module["selected"]]
            if not selected_modules:
                messagebox.showerror("Nenhum módulo selecionado", "Marque pelo menos um módulo na tabela.")
                return
            selected_capacity = sum(module["capacity"] for module in selected_modules)
            if selected_capacity:
                capacity_limit = min(available, selected_capacity)
            else:
                capacity_limit = available
        else:
            selected_capacity = 0
            capacity_limit = available

        if self.allocation_mode.get() == "percent":
            try:
                percent = int(self.percent_var.get())
            except ValueError:
                messagebox.showerror("Configuração inválida", "Informe uma porcentagem válida entre 1 e 100.")
                return
            if percent < 1 or percent > 100:
                messagebox.showerror("Configuração inválida", "Use uma porcentagem entre 1 e 100.")
                return
            target = int(capacity_limit * percent / 100)
            selection_description = f"{percent}% da RAM livre"
        else:
            try:
                requested_gib = float(self.amount_var.get().replace(",", "."))
            except ValueError:
                messagebox.showerror("Configuração inválida", "Informe uma quantidade válida em GiB.")
                return
            if requested_gib <= 0:
                messagebox.showerror("Configuração inválida", "A quantidade precisa ser maior que zero.")
                return
            target = int(requested_gib * GIB)
            if target > capacity_limit:
                messagebox.showerror(
                    "RAM insuficiente",
                    f"A quantidade escolhida ({requested_gib:.2f} GiB) excede o limite atual "
                    f"({capacity_limit / GIB:.2f} GiB, considerando módulos marcados e RAM livre).",
                )
                return
            selection_description = f"{requested_gib:.2f} GiB"

        if target < 16 * 1024 * 1024:
            messagebox.showerror("Quantidade muito baixa", "Escolha pelo menos 16 MiB para iniciar o teste.")
            return

        self.status_queue = self.ctx.Queue()
        self.stop_event = self.ctx.Event()
        process = self.ctx.Process(
            target=memory_worker,
            args=(target, self.stop_event, self.status_queue),
            name="RAM-stress",
        )
        self.processes = [process]
        self.running = True
        self.stopping = False
        self.timer_started_at = time.monotonic()
        self.timer_label.configure(text="Tempo: 00:00:00")
        self.progress.configure(maximum=target, value=0)
        self.phase_label.configure(text="Etapa: alocando memória")
        self.progress_detail.configure(text="0 bytes alocados")
        marked_info = (
            f" Capacidade marcada: {selected_capacity / GIB:.2f} GiB (referência, não isolamento físico)."
            if self.module_inventory else ""
        )
        self.add_log(
            f"Início do teste: {selection_description} (aprox. {target / GIB:.2f} GiB).{marked_info}"
        )
        process.start()

        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.percent_radio.configure(state="disabled")
        self.amount_radio.configure(state="disabled")
        self.percent_input.configure(state="disabled")
        self.amount_input.configure(state="disabled")
        self.status_label.configure(text="Iniciando alocação de memória...")
        self.update_timer()
        self.root.after(150, self.poll_workers)

    def stop(self) -> None:
        if self.running and self.stop_event is not None:
            self.stopping = True
            self.stop_event.set()
            self.status_label.configure(text="Parando e liberando a memória alocada...")
            self.root.after(100, self.poll_workers)

    def poll_workers(self) -> None:
        if not self.running:
            return
        messages = []
        try:
            while True:
                messages.append(self.status_queue.get_nowait())
        except queue.Empty:
            pass

        for message in messages:
            kind = message[0]
            if kind == "error":
                detail = message[1]
                self.status_label.configure(text=f"Erro: {detail} Encerrando o teste.")
                self.add_log(f"ERRO: {detail}")
                self.stop()
            elif kind == "ready":
                detail = message[1]
                self.status_label.configure(
                    text=f"{detail / (1024**2):.0f} MiB alocados; iniciando testes de memória."
                )
                self.phase_label.configure(text="Etapa: memória alocada; iniciando padrões")
                self.add_log(f"Alocação concluída: {detail / GIB:.2f} GiB.")
            elif kind == "pattern":
                detail = message[1]
                self.phase_label.configure(text=f"Etapa: {detail}")
                self.progress.configure(maximum=100, value=0)
                self.progress_detail.configure(text="Preparando etapa...")
                self.add_log(f"Iniciando {detail}.")
                if detail.endswith(": hammer"):
                    self.status_label.configure(
                        text="Executando acessos alternados aproximados; não é um teste Row Hammer físico."
                    )
                else:
                    self.status_label.configure(text=f"Executando {detail} em toda a área alocada.")
            elif kind == "alloc":
                allocated, target = message[1], message[2]
                self.progress.configure(maximum=target, value=allocated)
                self.progress_detail.configure(
                    text=f"Alocando {allocated / GIB:.2f} / {target / GIB:.2f} GiB"
                )
            elif kind == "phase":
                phase, total = message[1], message[2]
                self.phase_label.configure(text=f"Etapa: {phase}")
                self.progress.configure(maximum=total, value=0)
                self.progress_detail.configure(text=f"0 / {total / GIB:.2f} GiB")
                for item in self.address_table.get_children():
                    self.address_table.delete(item)
            elif kind == "range":
                operation, start_address, end_address = message[1], message[2], message[3]
                self.address_table.insert(
                    "", 0,
                    values=(
                        datetime.now().strftime("%H:%M:%S"),
                        operation,
                        f"0x{start_address:016X}",
                        f"0x{end_address:016X}",
                    ),
                )
            elif kind == "progress":
                completed, total = message[1], message[2]
                self.progress.configure(maximum=total, value=completed)
                self.progress_detail.configure(
                    text=f"{completed / GIB:.2f} / {total / GIB:.2f} GiB ({completed * 100 / total:.1f}%)"
                    if total else "Concluído"
                )

        alive = any(process.is_alive() for process in self.processes)
        if not alive:
            elapsed = time.monotonic() - self.timer_started_at if self.timer_started_at is not None else 0
            if self.timer_after_id is not None:
                self.root.after_cancel(self.timer_after_id)
                self.timer_after_id = None
            self.timer_label.configure(text=f"Total: {self.format_elapsed(elapsed)}")
            self.timer_started_at = None
            for process in self.processes:
                process.join(timeout=0)
                process.close()
            self.processes = []
            self.running = False
            self.stopping = False
            self.start_button.configure(state="normal")
            self.stop_button.configure(state="disabled")
            self.percent_radio.configure(state="normal")
            self.amount_radio.configure(state="normal")
            self.update_allocation_fields()
            if self.status_queue is not None:
                self.status_queue.close()
                self.status_queue = None
            self.status_label.configure(text="Teste encerrado; a memória dos processos foi liberada.")
            self.phase_label.configure(text="Etapa: encerrado")
            self.progress.configure(value=0)
            self.progress_detail.configure(text="")
            self.add_log("Teste encerrado e memória do processo liberada.")
            self.stop_event = None
            self.refresh_memory()
            return
        self.root.after(200, self.poll_workers)

    def close(self) -> None:
        if self.running:
            self.stop_event.set()
            for process in self.processes:
                process.join(timeout=1)
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=1)
                process.close()
            if self.status_queue is not None:
                self.status_queue.close()
        self.root.destroy()


def main() -> None:
    mp.freeze_support()
    root = tk.Tk()
    app = MemoryStressApp(root)
    try:
        root.mainloop()
    except KeyboardInterrupt:
        # Ctrl+C no terminal encerra a interface sem imprimir traceback.
        try:
            app.close()
        except (tk.TclError, AttributeError):
            pass


if __name__ == "__main__":
    main()
