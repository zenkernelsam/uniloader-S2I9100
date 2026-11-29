#ifndef I9100_CHARGE_AUX_H
#define I9100_CHARGE_AUX_H
#include <stdint.h>
#include <string.h>
#include "i9100-charge-sense.h"

/* Bounded, stepwise auxiliary charger observation. One call performs at most
 * one complete hardware transaction; control returns to policy/keys/USB
 * between steps. Eligibility is a snapshot of the real USB session: an open
 * current-generation session whose READY payload completed in an owned XFRC,
 * with no pending ACK/action/lease or control/IN transfer. */
#define I9100_CHARGE_AUX_MIN_INTERVAL_NS 30000000000ULL
#define I9100_CHARGE_AUX_TRANSIENT_WAIT_NS 500000000ULL
#define I9100_CHARGE_AUX_MAX_GROUP_NS 10000000000ULL
#define I9100_CHARGE_AUX_STEPS 10U

struct i9100_charge_aux_session {
 uint64_t ready_at;
 unsigned usb_ok,configured,opened,state,fault;
 unsigned had_ready,ready_owed,ready_pending,ready_queued,in_busy,ep1_busy;
 unsigned open_epoch,ready_epoch,setup_sequence;
 unsigned action_pending,action_ready,leased;
 unsigned ep0_state,ep0_inflight,ep0_remaining,ep0_need_zlp;
};

struct i9100_charge_aux {
 struct i9100_charge_sense partial;
 uint64_t next_group_ns,last_completed_ns,last_start_ns,wait_started_ns;
 unsigned group_sequence,completed_sequence,active,step,generation;
 unsigned finish_pending,waiting;
 unsigned progress_calls,denied_no_session,denied_rate,denied_busy,groups_started,groups_completed,cancelled_groups;
 unsigned cancel_reason,last_mask,rate_attempts;
};

static void i9100_charge_sense_unknown(struct i9100_charge_sense *sample)
{
 sample->sequence=sample->mask=sample->enabled=sample->stop_uncertain=0;
 sample->revision=sample->use_sub=0;sample->started_ns=sample->finished_ns=0;
 sample->adc=sample->gpl2con=sample->gpl2dat=sample->gpl2pud=0xffffffffU;
 sample->vcell=sample->soc=0xffffU;
 sample->status4=sample->mbcctrl2=sample->muicctrl2=sample->muicstatus2=0xffU;
}

static int i9100_charge_aux_ep0_busy(const struct i9100_charge_aux_session *session)
{
 return session->ep0_state!=0U || session->ep0_inflight || session->ep0_remaining || session->ep0_need_zlp;
}

static int i9100_charge_aux_session_base(const struct i9100_charge_aux_session *session)
{
 if(!session)return 0;
 /* had_ready is set only by i9u_ready_completed after the owned XFRC for
  * the current open epoch. Queueing/starting READY, enum, ring bytes or a
  * non-owned/older completion do not qualify. */
 return session->usb_ok && session->configured && session->opened && session->state==2U &&
  !session->fault && session->had_ready && !session->ready_owed &&
  !session->ready_pending && !session->ready_queued &&
  session->open_epoch && session->ready_epoch==session->open_epoch &&
  !session->action_pending && !session->action_ready && !session->leased;
}

static int i9100_charge_aux_session_transient(const struct i9100_charge_aux_session *session)
{
 return i9100_charge_aux_session_base(session) &&
  (session->in_busy || session->ep1_busy || i9100_charge_aux_ep0_busy(session));
}

static int i9100_charge_aux_session_qualified(const struct i9100_charge_aux_session *session)
{
 return i9100_charge_aux_session_base(session) && !session->in_busy && !session->ep1_busy &&
  !i9100_charge_aux_ep0_busy(session);
}

static void i9100_charge_aux_cancel(struct i9100_charge_aux *aux,unsigned reason)
{
 if(!aux->active)return;
 aux->active=0;aux->finish_pending=0;aux->waiting=0;
 aux->cancelled_groups++;aux->cancel_reason=reason;
 /* The rate ledger belongs to the actual attempt. Cancellation, close,
  * reset or generation changes never erase it or move it later. */
}

static int i9100_charge_aux_step(struct i9100_charge_aux *aux,
 const struct i9100_power_state *battery,struct i9100_power_hw *hw)
{
 struct i9100_charge_sense *sample=&aux->partial;
 uint16_t fuel=0;uint8_t value=0;unsigned adc=0;
 switch(aux->step){
 case 0:
  if(hw->write32 && hw->delay_us && i9100_power_charge_adc_read(hw,&adc)){sample->adc=adc;sample->mask|=1U;}
  break;
 case 1:
  if(battery->io.fuel_read && battery->io.fuel_read(battery->io.cookie,9,&fuel)){sample->vcell=fuel;sample->mask|=2U;}
  break;
 case 2:
  if(battery->io.fuel_read && battery->io.fuel_read(battery->io.cookie,0xff,&fuel)){sample->soc=fuel;sample->mask|=4U;}
  break;
 case 3:
  if(battery->io.pmic_read && battery->io.pmic_read(battery->io.cookie,0x10,&value)){sample->status4=value;sample->mask|=8U;}
  break;
 case 4:
  if(battery->io.pmic_read && battery->io.pmic_read(battery->io.cookie,0x51,&value)){sample->mbcctrl2=value;sample->mask|=16U;}
  break;
 case 5:
  if(battery->io.muic_read && battery->io.muic_read(battery->io.cookie,0x0d,&value)){sample->muicctrl2=value;sample->mask|=32U;}
  break;
 case 6:
  if(battery->io.muic_read && battery->io.muic_read(battery->io.cookie,5,&value)){sample->muicstatus2=value;sample->mask|=64U;}
  break;
 case 7:
  sample->gpl2con=hw->read32(hw->cookie,1,0x100);if(sample->gpl2con!=0xffffffffU)sample->mask|=128U;break;
 case 8:
  sample->gpl2dat=hw->read32(hw->cookie,1,0x104);if(sample->gpl2dat!=0xffffffffU)sample->mask|=256U;break;
 default:
  sample->gpl2pud=hw->read32(hw->cookie,1,0x108);if(sample->gpl2pud!=0xffffffffU)sample->mask|=512U;break;
 }
 aux->step++;
 return aux->step>=I9100_CHARGE_AUX_STEPS;
}

static int i9100_charge_aux_battery_current(const struct i9100_power_state *battery)
{
 return battery->ready && battery->valid && battery->present && battery->connected &&
  !battery->stop_uncertain && !battery->thermal_block;
}

/* Return 2 while a group is active, 1 when this call published it, 0 when no
 * hardware transaction ran. The final publish is deliberately deferred to a
 * later call so clock/sample/session/action freshness is checked after the
 * last hardware transaction has returned its resources. The caller passes
 * safety_ok false for clock failure, fresh detach/thermal/action cancellation
 * or local close/reset. */
static int i9100_charge_aux_progress(struct i9100_charge_aux *aux,
 struct i9100_charge_sense *latest,const struct i9100_power_state *battery,
 struct i9100_power_hw *hw,const struct i9100_charge_aux_session *session,unsigned safety_ok)
{
 if(!aux || !latest || !battery || !battery->ready || !hw || !hw->read32 || !battery->io.now_ns)return 0;
 aux->progress_calls++;
 uint64_t now=battery->io.now_ns(battery->io.cookie);
 if(!now || !i9100_charge_aux_battery_current(battery) || !safety_ok){
  i9100_charge_aux_cancel(aux,!now?1U:!i9100_charge_aux_battery_current(battery)?6U:3U);
  return 0;
 }
 if(aux->active && (!session || aux->generation!=session->open_epoch)){
  i9100_charge_aux_cancel(aux,4);return 0;
 }
 if(i9100_charge_aux_session_transient(session)){
  if(!aux->active){aux->denied_busy++;return 0;}
  if(!aux->waiting){aux->waiting=1;aux->wait_started_ns=now;return 0;}
  if(now<aux->wait_started_ns || now-aux->wait_started_ns>I9100_CHARGE_AUX_TRANSIENT_WAIT_NS){
   i9100_charge_aux_cancel(aux,5);return 0;
  }
  return 0;
 }
 aux->waiting=0;
 if(!i9100_charge_aux_session_qualified(session)){
  i9100_charge_aux_cancel(aux,2);
  aux->denied_no_session++;
  return 0;
 }
 if(aux->finish_pending){
  if(now<aux->partial.started_ns || now-aux->partial.started_ns>I9100_CHARGE_AUX_MAX_GROUP_NS){
   i9100_charge_aux_cancel(aux,7);return 0;
  }
  aux->finish_pending=0;aux->active=0;
  aux->partial.finished_ns=now;
  aux->groups_completed++;aux->completed_sequence=aux->partial.sequence;
  aux->last_completed_ns=now;aux->last_mask=aux->partial.mask;
  i9100_charge_sense_copy(latest,&aux->partial);
  return 1;
 }
 if(!aux->active){
  if(now<aux->next_group_ns){aux->denied_rate++;return 0;}
  i9100_charge_sense_unknown(&aux->partial);
  if(++aux->group_sequence==0)aux->group_sequence=1;
  aux->partial.sequence=aux->group_sequence;
  aux->partial.enabled=battery->enabled;aux->partial.stop_uncertain=battery->stop_uncertain;
  aux->partial.revision=battery->revision;aux->partial.use_sub=battery->use_sub;
  aux->partial.started_ns=now;aux->active=1;aux->step=0;aux->generation=session->open_epoch;aux->groups_started++;
  aux->rate_attempts++;aux->last_start_ns=now;aux->next_group_ns=now+I9100_CHARGE_AUX_MIN_INTERVAL_NS;
 }
 if(aux->active && (now<aux->partial.started_ns ||
   now-aux->partial.started_ns>I9100_CHARGE_AUX_MAX_GROUP_NS)){
  /* A complete transaction has returned, so this is the last safe boundary
   * before starting the next one. Do not spend more I/O on a group whose
   * known clock interval is already invalid or expired; the attempt ledger
   * remains owned by the original start. */
  i9100_charge_aux_cancel(aux,7);return 0;
 }
 int complete=i9100_charge_aux_step(aux,battery,hw);
 if(complete)aux->finish_pending=1;
 return 2;
}
#endif
