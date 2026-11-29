"""Decode same-group charger ADC/register evidence; no device access or mA claim."""
import re


def decode(block, sample):
    records = {}
    for tag in ('I9CS1', 'I9RG1'):
        rows = re.findall(rb'^'+tag.encode()+rb' ((?:[0-9a-f]{8} ){7}[0-9a-f]{8})\r?\n',
                          block, re.MULTILINE)
        if len(rows) != 1:
            raise ValueError('Exactly one complete '+tag+' must follow its timed charger sample')
        records[tag] = [int(value, 16) for value in rows[0].split()]
    timing, registers = records['I9CS1'], records['I9RG1']
    if timing[0] != sample['sequence'] or registers[0] != timing[0]:
        raise ValueError('ADC/register sample identity differs from its timed charger group')
    started_ms = (timing[2] << 32) | timing[1]
    duration_us, mask = timing[3:5]
    if not started_ms or duration_us > 500000 or mask & ~0x3ff:
        raise ValueError('ADC/register clock or validity mask is unqualified')
    if not 0 <= sample['measured_ms']-started_ms <= 502:
        raise ValueError('ADC/register evidence is stale or later than its timed charger sample')
    if duration_us > (sample['measured_ms']-started_ms+1)*1000:
        raise ValueError('ADC/register duration extends beyond its timed charger sample')
    adc, enabled, uncertain = timing[5:]
    if enabled > 1 or uncertain > 1 or (mask & 1 and adc > 4095) or (not mask & 1 and adc != 0xffffffff):
        raise ValueError('Invalid ADC or charger control state')
    vcell, soc, charger, muic = registers[1:5]
    if vcell > 0xffff or soc > 0xffff or charger > 0xffff or muic & 0xfe000000:
        raise ValueError('Native charger register width or reserved bits differ')
    revision, sub = (muic >> 16) & 255, (muic >> 24) & 1
    if revision > 15 or sub != int(8 <= revision <= 15):
        raise ValueError('Native charger controller differs from its board revision')
    names = ('vcell_raw', 'soc_vf_raw', 'pmic_status4', 'pmic_mbcctrl2',
             'muic_ctrl2', 'muic_status2', 'gpl2con', 'gpl2dat', 'gpl2pud')
    values = (vcell, soc, charger & 255, (charger >> 8) & 255,
              muic & 255, (muic >> 8) & 255, *registers[5:])
    value_masks = (2, 4, 8, 16, 32, 64, 128, 256, 512)
    decoded = {name: value if mask & bit else None for name, value, bit in zip(names, values, value_masks)}
    result = dict(sequence=timing[0], wire_version=1, started_ms=started_ms, duration_us=duration_us,
        mask=mask, charge_current_adc=adc if mask & 1 else None,
        enabled=bool(enabled), stop_uncertain=bool(uncertain), revision=revision,
        sub_charger=bool(sub), registers=decoded,
        observed_millivolts=vcell*625//8000 if mask & 2 else None,
        observed_soc=min(100, soc//256) if mask & 4 else None,
        net_charging_verified=False,
        limit='Raw ADC1 and charger/gauge readback at a bounded device time; no calibrated milliamps or net energy inferred')
    if (mask & 0x380) == 0x380 and sub:
        con, pins = registers[5:7]
        result['sub_enable_output'] = bool(pins & 4) if (con >> 8) & 15 == 1 else None
        result['sub_connected_pin'] = not bool(pins & 32) if not con & (15 << 20) else None
        result['sub_charging_pin'] = not bool(pins & 16) if not con & (15 << 16) else None
    if mask & 16:
        result['main_charger_enable_bits'] = (charger >> 8) & 0xc0
    if mask & 32:
        result['muic_low_power'] = bool(decoded['muic_ctrl2'] & 1)
        result['muic_charge_pump_enabled'] = bool(decoded['muic_ctrl2'] & 4)
        result['muic_accessory_detection_enabled'] = bool(decoded['muic_ctrl2'] & 32)
    if sub and mask & 512:
        result['sub_enable_pull'] = (decoded['gpl2pud'] >> 4) & 3
    issues = []
    if mask & 2 and (vcell == 0xffff or not 2500 <= result['observed_millivolts'] <= 4300):
        issues.append('VCELL readback outside qualified battery range')
    if mask & 4 and soc > 105*256:
        issues.append('SOC_VF readback outside qualified gauge range')
    if mask & 2 and abs(result['observed_millivolts']-sample['millivolts']) > 80:
        issues.append('VCELL changed more than 80mV across the bounded status/sense sample')
    if mask & 4 and abs(result['observed_soc']-sample['soc']) > 2:
        issues.append('SOC_VF differs by more than 2 percentage points from status')
    if mask & 8 and decoded['pmic_status4'] == 255:
        issues.append('PMIC STATUS4 readback is all ones')
    if sub and (mask & 0x390) == 0x390:
        if result['main_charger_enable_bits'] != 0:
            issues.append('Both charger controllers may be enabled on the sub-charger board')
        if result.get('sub_enable_output') is None or result['sub_enable_output'] != bool(enabled):
            issues.append('Selected charger enable pin/mux differs from its policy state')
        if result.get('sub_connected_pin') is None or result.get('sub_charging_pin') is None:
            issues.append('Selected charger status pins are not qualified inputs')
        elif bool(sample['charging']) != (result['sub_connected_pin'] and result['sub_charging_pin']):
            issues.append('Selected charger status pins differ from the timed charging state')
    elif not sub and mask & 16 and result['main_charger_enable_bits'] != (0xc0 if enabled else 0):
        issues.append('Main charger enable bits differ from its policy state')
    result['readback_issues'] = issues
    result['readback_consistent'] = not issues
    return result


_decode_v1 = decode


def decode_v2(block, sample):
    records = {}
    for tag in ('I9CS2', 'I9RG2'):
        rows = re.findall(rb'^'+tag.encode()+rb' ((?:[0-9a-f]{8} ){7}[0-9a-f]{8})\r?\n', block, re.MULTILINE)
        if len(rows) != 1:
            raise ValueError('Exactly one complete '+tag+' must follow its timed charger sample')
        records[tag] = [int(value, 16) for value in rows[0].split()]
    timing, registers = records['I9CS2'], records['I9RG2']
    report_id, sample_id = timing[0], timing[1]
    if registers[0] != report_id or registers[1] != sample_id or report_id != sample['sequence']:
        raise ValueError('Async report/sample identity differs from its timed charger group')
    started_ms = (timing[3] << 32) | timing[2]
    duration_us, mask, adc, flags = timing[4:8]
    availability = (flags >> 8) & 3
    enabled, uncertain = flags & 1, (flags >> 1) & 1
    if flags & ~0x303 or availability == 3:
        raise ValueError('Unknown async sample availability or reserved flag bits')
    names = ('vcell_raw', 'soc_vf_raw', 'pmic_status4', 'pmic_mbcctrl2',
             'muic_ctrl2', 'muic_status2', 'gpl2con', 'gpl2dat', 'gpl2pud')
    if availability == 0:
        unknown_registers_bad = (registers[2] != 0xffffffff or registers[3] != 0xffff or
            registers[4] != 0xffff or any(value != 0xffffffff for value in registers[5:]))
        if (sample_id or started_ms or duration_us or mask or adc != 0xffffffff or flags or
                unknown_registers_bad):
            raise ValueError('Unavailable async sample fabricates identity, interval, mask or current')
        return dict(sequence=report_id, sample_sequence=0, report_sequence=report_id, wire_version=2,
            availability='unavailable', sample_available=False, current_readback=False,
            started_ms=0, finished_ms=0, duration_us=0, mask=0, charge_current_adc=None,
            enabled=False, stop_uncertain=False, revision=0, sub_charger=False,
            registers={name: None for name in names}, observed_millivolts=None, observed_soc=None,
            readback_issues=[], readback_consistent=False, net_charging_verified=False,
            boot_qualification_allowed=False,
            limit='Explicit unavailable async sample; no start time, current, readback or boot qualification inferred')
    if not sample_id or not started_ms or not mask or mask & ~0x3ff or duration_us > 10000000:
        raise ValueError('Async sample identity, clock or validity mask is unqualified')
    # The wire stores floor(start_ns/1ms) and floor(duration_ns/1us), while
    # the timed report stores floor(report_ns/1ms). Treat these as intervals:
    # reject only relationships impossible under every in-quantum reading.
    finish_min_ns = started_ms*1000000 + duration_us*1000
    finish_max_ns = (started_ms+1)*1000000 + (duration_us+1)*1000 - 2
    report_min_ns = sample['measured_ms']*1000000
    report_max_ns = (sample['measured_ms']+1)*1000000 - 1
    future_impossible = finish_min_ns > report_max_ns
    stale_impossible = finish_max_ns + 1502*1000000 < report_min_ns
    if future_impossible or (availability == 1 and stale_impossible):
        raise ValueError('Async sample is future-dated or stale for its timed charger report')
    finished_ms = finish_min_ns//1000000
    finished_max_ms = finish_max_ns//1000000
    if (mask & 1 and adc > 4095) or (not mask & 1 and adc != 0xffffffff):
        raise ValueError('Invalid ADC state')
    packed, charger, muic = registers[2:5]
    vcell, soc = (packed >> 16) & 0xffff, packed & 0xffff
    if charger > 0xffff or muic & 0xfe000000:
        raise ValueError('Native charger register width or reserved bits differ')
    revision, sub = (muic >> 16) & 255, (muic >> 24) & 1
    if revision > 15 or sub != int(8 <= revision <= 15):
        raise ValueError('Native charger controller differs from its board revision')
    values = (vcell, soc, charger & 255, (charger >> 8) & 255,
              muic & 255, (muic >> 8) & 255, *registers[5:])
    value_masks = (2, 4, 8, 16, 32, 64, 128, 256, 512)
    decoded = {name: value if mask & bit else None for name, value, bit in zip(names, values, value_masks)}
    current = availability == 1
    result = dict(sequence=report_id, sample_sequence=sample_id, report_sequence=report_id, wire_version=2,
        availability='current' if current else 'historical', sample_available=True, current_readback=current,
        started_ms=started_ms, finished_ms=finished_ms, finished_max_ms=finished_max_ms,
        time_encoding='start floor-ms and duration floor-us; finished_ms is the earliest quantized bound',
        duration_us=duration_us, mask=mask,
        charge_current_adc=adc if mask & 1 else None, enabled=bool(enabled),
        stop_uncertain=bool(uncertain), revision=revision, sub_charger=bool(sub), registers=decoded,
        observed_millivolts=vcell*625//8000 if mask & 2 else None,
        observed_soc=min(100, soc//256) if mask & 4 else None,
        net_charging_verified=False, boot_qualification_allowed=current,
        limit='Async raw ADC1/register readback with explicit report/sample identity and interval; historical data is not current readback, milliamps, net energy or boot qualification')
    if (mask & 0x380) == 0x380 and sub:
        con, pins = registers[5:7]
        result['sub_enable_output'] = bool(pins & 4) if (con >> 8) & 15 == 1 else None
        result['sub_connected_pin'] = not bool(pins & 32) if not con & (15 << 20) else None
        result['sub_charging_pin'] = not bool(pins & 16) if not con & (15 << 16) else None
    if mask & 16: result['main_charger_enable_bits'] = (charger >> 8) & 0xc0
    if mask & 32:
        result['muic_low_power'] = bool(decoded['muic_ctrl2'] & 1)
        result['muic_charge_pump_enabled'] = bool(decoded['muic_ctrl2'] & 4)
        result['muic_accessory_detection_enabled'] = bool(decoded['muic_ctrl2'] & 32)
    if sub and mask & 512: result['sub_enable_pull'] = (decoded['gpl2pud'] >> 4) & 3
    issues = []
    if current:
        if mask & 2 and (vcell == 0xffff or not 2500 <= result['observed_millivolts'] <= 4300):
            issues.append('VCELL readback outside qualified battery range')
        if mask & 4 and soc > 105*256:
            issues.append('SOC_VF readback outside qualified gauge range')
        if mask & 2 and abs(result['observed_millivolts']-sample['millivolts']) > 80:
            issues.append('VCELL changed more than 80mV across the bounded status/sense sample')
        if mask & 4 and abs(result['observed_soc']-sample['soc']) > 2:
            issues.append('SOC_VF differs by more than 2 percentage points from status')
        if mask & 8 and decoded['pmic_status4'] == 255:
            issues.append('PMIC STATUS4 readback is all ones')
        if sub and (mask & 0x390) == 0x390:
            if result['main_charger_enable_bits'] != 0:
                issues.append('Both charger controllers may be enabled on the sub-charger board')
            if result.get('sub_enable_output') is None or result['sub_enable_output'] != bool(enabled):
                issues.append('Selected charger enable pin/mux differs from its policy state')
            if result.get('sub_connected_pin') is None or result.get('sub_charging_pin') is None:
                issues.append('Selected charger status pins are not qualified inputs')
            elif bool(sample['charging']) != (result['sub_connected_pin'] and result['sub_charging_pin']):
                issues.append('Selected charger status pins differ from the timed charging state')
        elif not sub and mask & 16 and result['main_charger_enable_bits'] != (0xc0 if enabled else 0):
            issues.append('Main charger enable bits differ from its policy state')
    result['readback_issues'] = issues
    result['readback_consistent'] = not issues
    return result


def decode(block, sample):
    if re.search(rb'^I9(?:CS|RG)2(?: |$)', block, re.MULTILINE):
        return decode_v2(block, sample)
    result = _decode_v1(block, sample)
    result.setdefault('current_readback', True)
    result.setdefault('sample_available', True)
    return result


def qualify_route(observed):
    """Check the new attached-path policy without rewriting legacy evidence."""
    if observed.get('current_readback') is False:
        raise ValueError('Historical or unavailable auxiliary evidence cannot qualify the attached path')
    if not observed.get('readback_consistent') or observed.get('stop_uncertain'):
        raise ValueError('Charger stop or native readback remains uncertain')
    if (observed['mask'] & 32) != 32:
        raise ValueError('Actual MAX8997 CONTROL2 readback required by the new policy')
    if observed['enabled'] and (observed['muic_low_power'] or not observed['muic_charge_pump_enabled']):
        raise ValueError('Enabled charger retains MUIC LowPwr or lacks CPEn')
    if observed['sub_charger'] and ((observed['mask'] & 512) != 512 or observed.get('sub_enable_pull') != 0):
        raise ValueError('MAX8922 CHG_EN still differs from the vendor no-pull configuration')
    return dict(sequence=observed['sequence'],muic_low_power=observed['muic_low_power'],
        muic_charge_pump_enabled=observed['muic_charge_pump_enabled'],
        muic_accessory_detection_enabled=observed['muic_accessory_detection_enabled'],
        sub_enable_pull=observed.get('sub_enable_pull'),
        limit='Control and GPIO readback only; no net battery current inferred')


def grouped(raw, timed):
    groups = []
    for index, sample in enumerate(timed):
        end = timed[index+1]['end_offset'] if index+1 < len(timed) else len(raw)
        block = raw[sample['end_offset']:end]
        if not re.search(rb'^I9(?:CS|RG)[12](?: |$)', block, re.MULTILINE):
            groups.append(dict(sequence=sample['sequence'], available=False,
                               error='ADC/register evidence absent from this legacy or dropped group'))
            continue
        try:
            result = decode(block, sample)
        except ValueError as error:
            groups.append(dict(sequence=sample['sequence'], available=False, error=str(error)))
        else:
            if result.get('sample_available') is False:
                groups.append(dict(result, available=False, error='auxiliary sample unavailable'))
            else:
                groups.append(dict(result, available=True))
    return groups


def decode_policy(block, sample, startup=None):
    records=re.findall(rb'^I9PS1 ((?:[0-9a-f]{8} ){7}[0-9a-f]{8})\r?\n',block,re.MULTILINE)
    if len(records)!=1:raise ValueError('One complete shared-policy record required per timed group')
    words=[int(value,16) for value in records[0].split()]
    sequence,polls=words[:2]
    sampled=(words[3]<<32)|words[2];scheduled=(words[5]<<32)|words[4]
    if sequence!=sample['sequence'] or not polls or not sampled or scheduled-sampled!=24000000 or words[6]>11 or words[7]>1:
        raise ValueError('Shared-policy sample identity, cadence or admission differs')
    if not 0<=sample['measured_ms']-sampled//24000<=1502:
        raise ValueError('Shared-policy measurement is stale or from a future clock')
    if startup is not None and (words[6],words[7])!=(startup[1],startup[0]):
        raise ValueError('Shared-policy and reported startup gate belong to different samples')
    return dict(sequence=sequence,policy_polls=polls,sampled_ticks=sampled,next_ticks=scheduled,
        sampled_ms=sampled//24000,qualified_samples=words[6],boot_ready=bool(words[7]),
        limit='Publisher cadence and frozen same-group admission; not an independent hardware timer trace')


def grouped_policy(raw,timed):
    results=[]
    for index,sample in enumerate(timed):
        end=timed[index+1]['end_offset'] if index+1<len(timed) else len(raw)
        block=raw[sample['end_offset']:end]
        try:observed=decode_policy(block,sample)
        except ValueError as error:results.append(dict(sequence=sample['sequence'],available=False,error=str(error)))
        else:results.append(dict(observed,available=True))
    return results


def decode_download(block,sample):
    records=re.findall(rb'^I9DS1 ((?:[0-9a-f]{8} ){7}[0-9a-f]{8})\r?\n',block,re.MULTILINE)
    if len(records)!=1:raise ValueError('One complete Download stop record required per timed group')
    words=[int(value,16) for value in records[0].split()]
    if words[0]!=sample['sequence'] or words[2]>words[1] or any(value>1 for value in words[3:7]):
        raise ValueError('Download stop record identity/count/state differs')
    reason=words[7] if words[7]<0x80000000 else words[7]-0x100000000
    if words[4]!=sample['valid'] or reason!=sample['reason']:
        raise ValueError('Download stop record is not the timed group policy snapshot')
    if words[3] and (not words[1] or words[5] or words[6]):
        raise ValueError('Confirmed Download stop retains an enabled or uncertain controller')
    return dict(sequence=words[0],attempts=words[1],denied=words[2],stop_confirmed=bool(words[3]),
        measurements_valid=bool(words[4]),enabled=bool(words[5]),stop_uncertain=bool(words[6]),reason=reason,
        limit='Guard attempts and hardware stop/readback status; Download enumeration or flash completion remains separate')


def grouped_download(raw,timed):
    groups=[]
    for index,sample in enumerate(timed):
        end=timed[index+1]['end_offset'] if index+1<len(timed) else len(raw)
        try:observed=decode_download(raw[sample['end_offset']:end],sample)
        except ValueError as error:groups.append(dict(sequence=sample['sequence'],available=False,error=str(error)))
        else:groups.append(dict(observed,available=True))
    return groups
