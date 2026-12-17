//! Android UI for the Rust rewrite.
//!
//! The actual Activity is an Android NativeActivity hosted by eframe/winit.
//! Android VpnService lifecycle integration is intentionally kept in a
//! separate tiny platform adapter and is not mixed into the DPI engine.

#[cfg(target_os = "android")]
mod android_app {
    use eframe::egui;
    use egui::{Color32, CornerRadius, FontId, RichText, Stroke, Vec2};

    const PRIMARY: Color32 = Color32::from_rgb(0x59, 0x76, 0xDF);
    const PRIMARY_DARK: Color32 = Color32::from_rgb(0x3C, 0x52, 0xA3);
    const SURFACE: Color32 = Color32::from_rgb(0xF5, 0xF5, 0xF5);
    const TEXT: Color32 = Color32::from_rgb(0x21, 0x21, 0x21);
    const MUTED: Color32 = Color32::from_rgb(0x75, 0x75, 0x75);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Page {
        Home,
        Settings,
        Editor,
        Test,
        DomainLists,
    }

    pub struct ByeDpiApp {
        page: Page,
        connected: bool,
        status_message: String,
        proxy_ip: String,
        proxy_port: String,
        selected_strategy: String,
        command_line: String,
        vpn_mode: bool,
        ipv6_enabled: bool,
        autostart: bool,
        auto_connect: bool,
        test_running: bool,
        test_progress: String,
        domain_list_text: String,
    }

    impl Default for ByeDpiApp {
        fn default() -> Self {
            Self {
                page: Page::Home,
                connected: false,
                status_message: String::new(),
                proxy_ip: "127.0.0.1".into(),
                proxy_port: "1080".into(),
                selected_strategy: "По умолчанию".into(),
                command_line: "-o1 -e97 -An -Ku -a1 -An".into(),
                vpn_mode: true,
                ipv6_enabled: false,
                autostart: false,
                auto_connect: false,
                test_running: false,
                test_progress: "Ожидание запуска".into(),
                domain_list_text: String::new(),
            }
        }
    }

    impl ByeDpiApp {
        pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
            let mut visuals = egui::Visuals::light();
            visuals.panel_fill = Color32::WHITE;
            visuals.window_fill = SURFACE;
            visuals.widgets.noninteractive.fg_stroke.color = TEXT;
            visuals.widgets.inactive.fg_stroke.color = TEXT;
            visuals.widgets.hovered.fg_stroke.color = PRIMARY;
            visuals.widgets.active.fg_stroke.color = PRIMARY_DARK;
            cc.egui_ctx.set_visuals(visuals);
            Self::default()
        }

        fn toolbar(&mut self, ctx: &egui::Context) {
            egui::TopBottomPanel::top("app_toolbar")
                .exact_height(56.0)
                .frame(
                    egui::Frame::new()
                        .fill(PRIMARY_DARK)
                        .inner_margin(egui::Margin::symmetric(16, 8)),
                )
                .show(ctx, |ui| {
                    ui.horizontal_centered(|ui| {
                        if self.page != Page::Home && ui.button("‹").clicked() {
                            self.page = Page::Home;
                        }
                        ui.label(
                            RichText::new("ByeByeDPI")
                                .font(FontId::proportional(20.0))
                                .strong()
                                .color(Color32::WHITE),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("⋮").clicked() {
                                self.status_message =
                                    "Меню действий будет подключено при переносе системных функций"
                                        .into();
                            }
                        });
                    });
                });
        }

        fn home(&mut self, ui: &mut egui::Ui) {
            ui.with_layout(egui::Layout::top_down(egui::Align::Center), |ui| {
                ui.add_space(22.0);
                let button = egui::Button::new(
                    RichText::new("⏻")
                        .font(FontId::proportional(56.0))
                        .color(Color32::WHITE),
                )
                .fill(if self.connected {
                    Color32::from_rgb(0x4C, 0xAF, 0x50)
                } else {
                    PRIMARY
                })
                .stroke(Stroke::NONE)
                .corner_radius(CornerRadius::same(70));
                if ui.add_sized(Vec2::splat(140.0), button).clicked() {
                    self.status_message =
                        "Запуск будет подключён после завершения Rust VPN-сервиса".into();
                }

                ui.add_space(14.0);
                let status = if self.connected {
                    "Подключено"
                } else {
                    "Отключено"
                };
                ui.label(RichText::new(status).size(16.0).color(TEXT));
                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!("{}:{}", self.proxy_ip, self.proxy_port))
                        .size(14.0)
                        .color(MUTED),
                );

                if !self.status_message.is_empty() {
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new(&self.status_message)
                            .size(12.0)
                            .color(PRIMARY_DARK),
                    );
                }

                ui.add_space(14.0);
                egui::Frame::new()
                    .fill(SURFACE)
                    .corner_radius(CornerRadius::same(24))
                    .stroke(Stroke::new(1.0, Color32::from_gray(225)))
                    .inner_margin(egui::Margin::symmetric(18, 8))
                    .show(ui, |ui| {
                        ui.set_max_width(280.0);
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(format!(
                                        "{}\n{}",
                                        self.selected_strategy, self.command_line
                                    ))
                                    .size(12.0)
                                    .color(TEXT),
                                )
                                .fill(SURFACE)
                                .stroke(Stroke::NONE),
                            )
                            .clicked()
                        {
                            self.page = Page::Editor;
                        }
                    });
            });

            ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
                ui.add_space(20.0);
                if ui.available_width() > 0.0 {
                    ui.horizontal(|ui| {
                        self.action_card(ui, "⚙", "Настройки", Page::Settings);
                        ui.add_space(12.0);
                        self.action_card(ui, "≡", "Редактор", Page::Editor);
                    });
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        self.action_card(ui, "◷", "Тест прокси", Page::Test);
                        ui.add_space(12.0);
                        self.action_card(ui, "☷", "Списки доменов", Page::DomainLists);
                    });
                }
            });
        }

        fn action_card(&mut self, ui: &mut egui::Ui, glyph: &str, title: &str, page: Page) {
            let width = ((ui.available_width() - 12.0) / 2.0).max(100.0);
            egui::Frame::new()
                .fill(SURFACE)
                .corner_radius(CornerRadius::same(12))
                .stroke(Stroke::new(1.0, Color32::from_gray(225)))
                .inner_margin(egui::Margin::symmetric(8, 14))
                .show(ui, |ui| {
                    ui.set_min_width(width - 16.0);
                    ui.set_max_width(width - 16.0);
                    if ui
                        .add_sized(
                            [width - 16.0, 76.0],
                            egui::Button::new(
                                egui::RichText::new(format!("{glyph}\n{title}"))
                                    .size(14.0)
                                    .color(TEXT),
                            )
                            .fill(SURFACE)
                            .stroke(Stroke::NONE),
                        )
                        .clicked()
                    {
                        self.page = page;
                    }
                });
        }

        fn settings(&mut self, ui: &mut egui::Ui) {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.heading("Основные настройки");
                ui.separator();

                ui.group(|ui| {
                    ui.label(RichText::new("Подключение").strong());
                    ui.horizontal(|ui| {
                        ui.label("Режим:");
                        egui::ComboBox::from_id_salt("mode")
                            .selected_text(if self.vpn_mode { "VPN" } else { "Прокси" })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.vpn_mode, true, "VPN");
                                ui.selectable_value(&mut self.vpn_mode, false, "Прокси");
                            });
                    });
                    ui.horizontal(|ui| {
                        ui.label("IP прокси");
                        ui.text_edit_singleline(&mut self.proxy_ip);
                    });
                    ui.horizontal(|ui| {
                        ui.label("Порт");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.proxy_port).desired_width(90.0),
                        );
                    });
                    ui.checkbox(&mut self.ipv6_enabled, "Включить IPv6");
                });

                ui.add_space(10.0);
                ui.group(|ui| {
                    ui.label(RichText::new("Автоматизация").strong());
                    ui.checkbox(&mut self.autostart, "Автозапуск при загрузке");
                    ui.checkbox(&mut self.auto_connect, "Автоматическое подключение");
                });

                ui.add_space(10.0);
                ui.group(|ui| {
                    ui.label(RichText::new("Информация").strong());
                    ui.label("Интерфейс и настройки переносятся в Rust.");
                    ui.label(
                        "Сохранение настроек и системные разрешения будут подключены отдельно.",
                    );
                });
            });
        }

        fn editor(&mut self, ui: &mut egui::Ui) {
            ui.heading("Параметры ByeDPI");
            ui.label("Командная строка");
            ui.add(
                egui::TextEdit::multiline(&mut self.command_line)
                    .desired_rows(5)
                    .desired_width(f32::INFINITY),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Сохранить").clicked() {
                    self.status_message =
                        "Настройки пока хранятся только в состоянии интерфейса".into();
                    self.page = Page::Home;
                }
                if ui.button("Сбросить").clicked() {
                    self.command_line = "-o1 -e97 -An -Ku -a1 -An".into();
                }
            });
        }

        fn test(&mut self, ui: &mut egui::Ui) {
            ui.vertical_centered(|ui| {
                ui.add_space(10.0);
                if ui
                    .add_sized(
                        [150.0, 42.0],
                        egui::Button::new(if self.test_running {
                            "Остановить"
                        } else {
                            "Начать тест"
                        })
                        .fill(PRIMARY),
                    )
                    .clicked()
                {
                    self.test_running = !self.test_running;
                    self.test_progress = if self.test_running {
                        "Тестовый движок ещё не подключён".into()
                    } else {
                        "Тест остановлен".into()
                    };
                }
                ui.label(&self.test_progress);
            });
            ui.separator();
            ui.label("Список стратегий появится здесь после переноса тестового модуля.");
            ui.add_space(8.0);
            ui.label(
                RichText::new("Результаты тестирования будут отображаться в этом разделе.")
                    .color(MUTED),
            );
        }

        fn domain_lists(&mut self, ui: &mut egui::Ui) {
            ui.heading("Списки доменов");
            ui.label(
                "Редактирование и управление списками будет перенесено из текущего приложения.",
            );
            ui.add_space(10.0);
            ui.add(
                egui::TextEdit::multiline(&mut self.domain_list_text)
                    .desired_rows(12)
                    .desired_width(f32::INFINITY)
                    .hint_text("example.com\nexample.org"),
            );
            if ui.button("Сохранить список").clicked() {
                self.status_message = "Хранение списков ещё не подключено".into();
                self.page = Page::Home;
            }
        }
    }

    impl eframe::App for ByeDpiApp {
        fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
            self.toolbar(ctx);
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(Color32::WHITE)
                        .inner_margin(egui::Margin::symmetric(24, 12)),
                )
                .show(ctx, |ui| match self.page {
                    Page::Home => self.home(ui),
                    Page::Settings => self.settings(ui),
                    Page::Editor => self.editor(ui),
                    Page::Test => self.test(ui),
                    Page::DomainLists => self.domain_lists(ui),
                });
        }
    }

    pub fn run(app: winit::platform::android::activity::AndroidApp) {
        android_logger::init_once(
            android_logger::Config::default().with_max_level(log::LevelFilter::Info),
        );
        let options = eframe::NativeOptions {
            android_app: Some(app),
            ..Default::default()
        };
        eframe::run_native(
            "ByeByeDPI",
            options,
            Box::new(|creation_context| Ok(Box::new(ByeDpiApp::new(creation_context)))),
        )
        .expect("ByeByeDPI UI failed to start");
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: winit::platform::android::activity::AndroidApp) {
    android_app::run(app);
}

#[cfg(test)]
mod tests {
    #[test]
    fn host_build_of_android_ui_crate_is_available() {
        assert!(cfg!(not(target_os = "android")));
    }
}
