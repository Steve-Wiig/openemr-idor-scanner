<?php
require_once("../../globals.php");

class ORDataObject { public function persist() {} }
class FormEntity extends ORDataObject {
    public $id;
    function __construct($id = null) { $this->id = $id; }
    function set_pid($p) { $this->pid = $p; }
}
class NormaliseOnlyCtrl extends Controller {
    public $form;
    function do_save() {
        $fid = filter_input(INPUT_POST, 'id', FILTER_VALIDATE_INT);
        $this->form = $fid > 0 ? new FormEntity($fid) : new FormEntity();
        parent::populate_object($this->form);
        EncounterFormAccess::applySessionPidToForm($this->form);
        $this->form->persist();
    }
}
$c = new NormaliseOnlyCtrl();
echo $c->do_save();
