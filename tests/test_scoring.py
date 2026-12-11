from proton_wg.servers.scoring import (SCORE_ICMP, SCORE_TCP_PORT, SCORE_UDP_PORT, latency_factor, load_factor,
                                       score_server)


def test_latency_factor_is_one_at_zero_and_half_at_250ms():
    assert latency_factor(0) == 1.0
    assert latency_factor(250) == 0.5


def test_load_factor_bounds():
    assert load_factor(None) == 1.0
    assert load_factor(0) == 1.0
    assert abs(load_factor(100) - 0.4) < 1e-9
    assert load_factor(500) == load_factor(100)  # clamped
    assert load_factor(-5) == 1.0


def test_no_answers_scores_zero():
    assert score_server() == 0


def test_instant_answers_give_full_points():
    assert score_server(udp_ports = {51820: 0}) == SCORE_UDP_PORT
    assert score_server(tcp_ports = {443: 0}) == SCORE_TCP_PORT
    assert score_server(icmp_rtt = 0) == SCORE_ICMP


def test_more_ports_and_lower_latency_score_higher():
    assert score_server(udp_ports = {443: 20, 51820: 20}) > score_server(udp_ports = {443: 20})
    assert score_server(udp_ports = {443: 20}) > score_server(udp_ports = {443: 300})


def test_load_lowers_the_score():
    assert score_server(udp_ports = {443: 20}, load = 90) < score_server(udp_ports = {443: 20}, load = 10)
