-- Панель показывает, когда коммутатор последний раз обращался к NAC.

CREATE INDEX auth_events_switch ON auth_events (switch_address, at);
